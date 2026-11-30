import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { solveChallenge } from "altcha-lib";
import { deriveKey } from "altcha-lib/algorithms/web/pbkdf2";
import { handleHostedGateway } from "../src/lib/pilot-access.mjs";
import { createPilotBrowserAdmission } from "../src/lib/pilot-browser-admission.mjs";

const origin = new URL("https://vpn.example.test");
const firstInvite = "a".repeat(43);
const secondInvite = "b".repeat(43);

function fixture(options = {}) {
  const calls = [];
  const enrollments = [firstInvite, secondInvite].map((invite) => ({
    invitationDigest: createHash("sha256").update(invite).digest(),
    flexible: true,
    service: {
      get(token) {
        calls.push({ token, invite });
        return { ready: true };
      },
      post(body, token) {
        calls.push({ body, token, invite });
        return { queued: true };
      },
    },
  }));
  const check = createPilotBrowserAdmission(options);
  function send({ invite = firstInvite, method = "GET", headers = {}, body } = {}) {
    return handleHostedGateway(new Request(origin, {
      method,
      headers: { Host: origin.host, "X-Rookstride-Invite": invite, ...headers },
      body,
    }), origin, enrollments, check);
  }
  function verify(proof, options = {}) {
    return send({
      method: "POST",
      ...options,
      headers: { Origin: origin.origin, "X-Rookstride-ALTCHA": proof, ...options.headers },
    });
  }
  return { send, verify, calls };
}

function encode(proof) {
  return Buffer.from(JSON.stringify(proof)).toString("base64url");
}

async function solvedChallenge(response) {
  assert.equal(response.status, 428);
  assert.equal(response.headers.get("cache-control"), "no-store");
  const { id, challenge } = await response.json();
  const solution = await solveChallenge({ challenge, deriveKey, timeout: 15_000 });
  assert.ok(solution, "The web PBKDF2 solver completed a real hosted challenge");
  return { id, counter: solution.counter, derivedKey: solution.derivedKey };
}

test("only an invited same-origin browser with a fresh proof can reach the worker", async () => {
  const { send, verify, calls } = fixture();
  const closed = await send({ invite: "invalid" });
  assert.equal(closed.status, 401);
  assert.equal(await closed.text(), "");
  assert.equal((await send({ headers: { Origin: "https://foreign.example" } })).status, 403);
  assert.equal((await send({ headers: { Host: "other.example" } })).status, 403);
  assert.equal((await send({
    method: "POST",
    headers: { Origin: origin.origin, "Content-Type": "application/json" },
    body: JSON.stringify({ action: "inspect" }),
  })).status, 403);
  assert.equal(calls.length, 0);

  const proof = encode(await solvedChallenge(await send()));
  assert.equal((await verify(proof, { invite: secondInvite })).status, 403);
  assert.equal((await verify(proof, { headers: { Origin: "https://foreign.example" } })).status, 403);
  assert.equal((await verify(proof, { headers: { Authorization: "Bearer a" } })).status, 403);
  assert.equal((await verify(proof, { body: "unexpected" })).status, 403);

  const attempts = await Promise.all([verify(proof), verify(proof)]);
  assert.deepEqual(attempts.map((response) => response.status).sort(), [204, 403]);
  const successful = attempts.find((response) => response.status === 204);
  assert.equal(successful.headers.get("x-rookstride-flexible-targets"), "1");
  const grant = successful.headers.get("x-rookstride-browser-grant");
  assert.match(grant, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(successful.headers.get("set-cookie"), null);
  assert.equal(calls.length, 0, "Challenge verification cannot call a gateway action");

  const session = "c".repeat(43);
  const headers = { "X-Rookstride-Browser-Grant": grant, Authorization: `Bearer ${session}` };
  assert.equal((await send({ headers, invite: secondInvite })).status, 403);
  assert.equal((await send({ headers, invite: "" })).status, 401);
  assert.equal((await send({ headers })).status, 200);
  assert.deepEqual(calls, [{ token: session, invite: firstInvite }]);
});

test("a forged counter burns its challenge and expired challenges and grants fail closed", async () => {
  let time = Date.now();
  const { send, verify, calls } = fixture({ now: () => time });
  const first = await solvedChallenge(await send());
  const wrongCounter = first.counter === 5000 ? 4999 : first.counter + 1;
  assert.equal((await verify(encode({ ...first, counter: wrongCounter }))).status, 403);
  assert.equal((await verify(encode(first))).status, 403);

  const expired = await solvedChallenge(await send());
  time += 120_000;
  assert.equal((await verify(encode(expired))).status, 403);

  const fresh = await solvedChallenge(await send());
  const granted = await verify(encode(fresh));
  assert.equal(granted.status, 204);
  const grant = granted.headers.get("x-rookstride-browser-grant");
  time += 4 * 60 * 60_000;
  const headers = { "X-Rookstride-Browser-Grant": grant };
  assert.equal((await send({ headers: { ...headers, Authorization: "Bearer fixture" } })).status, 403);
  assert.equal((await send({ headers })).status, 428);
  assert.equal(calls.length, 0);
});

test("pending work and challenge issuance are bounded per invitation", async () => {
  let time = Date.now();
  const { send, verify } = fixture({ now: () => time });
  const first = await Promise.all(Array.from({ length: 6 }, () => send()));
  assert.deepEqual(first.map((response) => response.status).sort(), [428, 428, 428, 428, 429, 429]);
  assert.equal(first.find((response) => response.status === 429).headers.get("retry-after"), "60");
  const ids = await Promise.all(first.filter((response) => response.status === 428)
    .map(async (response) => (await response.json()).id));
  for (const id of ids) {
    const invalid = encode({ id, counter: 2000, derivedKey: "0".repeat(64) });
    assert.equal((await verify(invalid)).status, 403);
  }
  assert.equal((await send()).status, 428);
  assert.equal((await send()).status, 428);
  assert.equal((await send()).status, 429);
  assert.equal((await send({ invite: secondInvite })).status, 428);
  time += 60_001;
  assert.equal((await send()).status, 428);
});

test("account-free verification expires at four hours even after a valid status check", async () => {
  let time = Date.now();
  const scope = createHash("sha256").update("account-free beta test").digest();
  const check = createPilotBrowserAdmission({ now: () => time, publicBeta: true });
  const opening = () => check(new Request(origin), scope, true);
  const proof = encode(await solvedChallenge(await opening()));
  const grant = await check(new Request(origin, {
    method: "POST", headers: { "X-Rookstride-ALTCHA": proof },
  }), scope, false);
  assert.match(grant, /^[A-Za-z0-9_-]{43}$/);

  const status = () => check(new Request(origin, {
    method: "POST", headers: { "X-Rookstride-Browser-Grant": grant },
  }), scope, false);
  time += 4 * 60 * 60_000 - 1;
  assert.equal(await status(), undefined);
  time++;
  const expired = await status();
  assert.equal(expired.status, 403);
  assert.equal(expired.headers.get("x-rookstride-reverify"), "1");
  assert.equal((await opening()).status, 428);
});
