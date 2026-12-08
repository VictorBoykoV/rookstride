import { randomBytes, randomInt } from "node:crypto";
import { createChallenge, verifySolution } from "altcha-lib";
import { deriveKey } from "altcha-lib/algorithms/pbkdf2";
import { gatewayHeaders } from "./gateway-http.mjs";

const challengeAge = 120_000;
const browserAge = 4 * 60 * 60_000;
const attemptWindow = 60_000;
const maxPending = 24;
const maxPendingPerInvite = 4;
const maxIssuesPerInvite = 6;
const maxBrowsers = 24;
const maxBrowsersPerInvite = 6;
const proofHeader = "x-rookstride-altcha";
const grantHeader = "x-rookstride-browser-grant";
const identifier = /^[A-Za-z0-9_-]{22}$/;
const browserToken = /^[A-Za-z0-9_-]{43}$/;
const key = /^[0-9a-f]{64}$/;

function readProof(value) {
  if (!/^[A-Za-z0-9_-]{80,256}$/.test(value)) return;
  let proof;
  try {
    proof = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
  } catch {
    return;
  }
  if (
    !proof || Object.keys(proof).length !== 3 ||
    typeof proof.id !== "string" || !identifier.test(proof.id) ||
    !Number.isInteger(proof.counter) || proof.counter < 2_000 || proof.counter > 5_000 ||
    typeof proof.derivedKey !== "string" || !key.test(proof.derivedKey)
  ) return;
  return proof;
}

function verificationRequired(reverify = false) {
  return Response.json({
    message: "Complete browser verification by reopening the VPN workspace.",
    messageKey: "browserVerificationRequired",
  }, { status: 403, headers: { ...gatewayHeaders, ...(reverify && { "X-Rookstride-Reverify": "1" }) } });
}

export function createPilotBrowserAdmission({ now = Date.now, publicBeta = false, onProof } = {}) {
  const signingKey = randomBytes(32).toString("hex");
  const pending = new Map();
  const browsers = new Map();
  const issues = new Map();
  const expire = (entries, time) => {
    for (const [id, record] of entries)
      if (record.expires <= time) entries.delete(id);
  };
  const count = (entries, scope) => {
    let total = 0;
    for (const record of entries.values())
      if (record.scope === scope) total++;
    return total;
  };

  async function issue(scope, time, group, previous) {
    expire(pending, time);
    const recent = (issues.get(group) ?? []).filter((issued) => issued + attemptWindow > time);
    if (publicBeta) {
      for (const [id, timestamps] of issues)
        if (timestamps.at(-1) + attemptWindow <= time) issues.delete(id);
    }
    if (
      recent.length >= (publicBeta ? 90 : maxIssuesPerInvite) || pending.size >= (publicBeta ? 64 : maxPending) ||
      (!publicBeta && count(pending, scope) >= maxPendingPerInvite) ||
      (publicBeta && !issues.has(group) && issues.size >= 1024)
    ) return new Response(null, {
      status: 429,
      headers: { ...gatewayHeaders, "Retry-After": "60" },
    });

    recent.push(time);
    issues.set(group, recent);
    const id = randomBytes(16).toString("base64url");
    const record = { scope, previous, started: time, expires: time + challengeAge };
    // Reserve a slot synchronously before challenge generation yields.
    pending.set(id, record);
    try {
      record.challenge = await createChallenge({
        algorithm: "PBKDF2/SHA-256",
        cost: 1_000,
        counter: randomInt(2_000, 5_001),
        deriveKey,
        expiresAt: new Date(record.expires),
        hmacSignatureSecret: signingKey,
      });
      return Response.json({ id, challenge: record.challenge }, {
        status: 428,
        headers: gatewayHeaders,
      });
    } catch (error) {
      pending.delete(id);
      throw error;
    }
  }

  async function verify(value, scope, time, priorGrant) {
    const proof = readProof(value);
    const record = proof && pending.get(proof.id);
    if (!record?.challenge || record.scope !== scope || record.expires <= time ||
        record.previous && record.previous !== priorGrant)
      return verificationRequired();

    // Consume once even if the solution fails. A proof cannot race another verifier.
    pending.delete(proof.id);
    const verified = await verifySolution({
      challenge: record.challenge,
      deriveKey,
      hmacSignatureSecret: signingKey,
      solution: { counter: proof.counter, derivedKey: proof.derivedKey },
    });
    const verifiedAt = now();
    try { onProof?.(verifiedAt - record.started, verified.verified && record.expires > verifiedAt); } catch { /* Metrics are optional. */ }
    if (!verified.verified || record.expires <= verifiedAt) return verificationRequired();

    expire(browsers, verifiedAt);
    const previous = browsers.get(record.previous);
    if (previous && previous.scope === scope) {
      previous.verifiedAt = verifiedAt;
      previous.reverify = false;
      previous.assistantIdentity = Symbol();
      return record.previous;
    }
    if (browsers.size >= (publicBeta ? 500 : maxBrowsers) ||
        (!publicBeta && count(browsers, scope) >= maxBrowsersPerInvite))
      return new Response(null, { status: 429, headers: { ...gatewayHeaders, "Retry-After": "60" } });

    const token = randomBytes(32).toString("base64url");
    browsers.set(token, { scope, expires: verifiedAt + browserAge, verifiedAt, assistantIdentity: Symbol() });
    return token;
  }

  async function checkBrowser(request, invitationDigest, opening, sourceGroup) {
    // The caller has already verified this digest and the exact credential origin.
    const scope = invitationDigest.toString("hex");
    const time = now();
    const grant = request.headers.get(grantHeader);
    const proof = request.headers.get(proofHeader);
    if (proof !== null) {
      const length = request.headers.get("content-length");
      if (request.method !== "POST" || request.body !== null || request.headers.has("authorization") ||
          request.headers.has("transfer-encoding") || length !== null && length !== "0")
        return verificationRequired();
      return verify(proof, scope, time, grant);
    }

    expire(browsers, time);
    const record = grant && browserToken.test(grant) && browsers.get(grant);
    if (record?.scope === scope && !record.reverify) return;
    return opening ? issue(scope, time, sourceGroup ?? scope, record?.reverify ? grant : undefined)
      : verificationRequired(publicBeta);
  }

  checkBrowser.requireVerification = (grant) => {
    const record = browsers.get(grant);
    if (record) record.reverify = true;
  };
  checkBrowser.verifiedAt = (grant) => browsers.get(grant)?.verifiedAt;
  checkBrowser.assistantIdentity = (grant) => {
    const record = browsers.get(grant);
    if (record && !record.reverify && record.expires > now()) return record.assistantIdentity;
  };
  return checkBrowser;
}
