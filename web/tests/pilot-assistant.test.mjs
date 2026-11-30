import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";

const origin = new URL("https://pilot.example");
const session = randomBytes(32).toString("base64url");
function request(headers, body) {
  return new Request(new URL("/vpn/api", origin), {
    method: "POST",
    headers: { host: origin.host, ...headers },
    ...(body && { body: JSON.stringify(body) }),
  });
}
function authorize(assistant, service, action = "create", preset = "", headers = {}) {
  return assistant.authorize(request({
    authorization: "Bearer " + session,
    "x-rookstride-assistant-access": action,
    "x-rookstride-assistant-mode": "single",
    ...(preset && { "x-rookstride-assistant-preset": preset }),
    ...headers,
  }), service);
}
function exchange(assistant, token, method, params, headers = {}) {
  return assistant.handle(request({
    authorization: "Bearer " + token,
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
    ...headers,
  }, { jsonrpc: "2.0", id: 1, method, params }));
}

test("hosted MCP uses a closed operation list and can execute a browser-approved preset only once", async () => {
  const assistant = createPilotAssistant(origin);
  let open = true;
  const calls = [];
  const service = {
    get(token) {
      assert.equal(token, session);
      if (!open) throw new Error("closed");
      return { state: "protocolInstalled", method: "awg", connection: { secret: "never return" } };
    },
    async post(input, token) {
      assert.equal(token, session);
      calls.push(input);
      return { filtering: {
        presets: ["standard", input.level ?? "strict"], queries: 19, blocked: 2, protectionEnabled: true,
      } };
    },
  };
  const reply = await authorize(assistant, service, "create", "strong");
  assert.equal(reply.status, 200);
  const { token } = await reply.json();
  const response = await exchange(assistant, token, "tools/list", {});
  assert.equal(response.headers.get("cache-control"), "no-store");
  const listed = (await response.json()).result.tools.map(({ name }) => name);
  assert.deepEqual(listed, ["vpn_status", "vpn_usage", "vpn_guest_count", "vpn_dns_preset", "apply_browser_approved_dns_preset"]);
  assert.equal((await exchange(assistant, token, "tools/list", {}, { origin: "https://foreign.example" })).status, 403);
  const call = async (name, args = {}) => {
    const response = await exchange(assistant, token, "tools/call", { name, arguments: args });
    return response.json();
  };
  const status = await call("vpn_status");
  assert.equal(status.result.content[0].text, '{"state":"installed","mode":"single","method":"awg"}');
  const read = await call("vpn_dns_preset");
  assert.equal(read.result.content[0].text, '{"presets":["standard","strict"]}');
  const invalid = await call("apply_browser_approved_dns_preset", { level: "strict" });
  assert.ok(invalid.error || invalid.result.isError);
  const changed = await call("apply_browser_approved_dns_preset");
  assert.equal(changed.result.content[0].text, '{"level":"strong"}');
  const duplicate = await call("apply_browser_approved_dns_preset");
  assert.ok(duplicate.error || duplicate.result.isError);
  assert.deepEqual(calls, [{ action: "protocolFilter" }, { action: "protocolFilter", level: "strong", confirmed: true }]);
  open = false;
  assert.equal((await exchange(assistant, token, "tools/list", {})).status, 401);
});

test("hosted MCP tokens can be revoked or expire and a ready host cannot create one", async () => {
  let tick = 0;
  const assistant = createPilotAssistant(origin, () => tick);
  assert.equal((await authorize(assistant, { get: () => ({ state: "ready" }) })).status, 409);
  const service = { get: () => ({ state: "installed" }) };
  const first = await (await authorize(assistant, service)).json();
  await authorize(assistant, service, "revoke");
  assert.equal((await exchange(assistant, first.token, "tools/list", {})).status, 401);
  const second = await (await authorize(assistant, service)).json();
  tick = second.expires;
  assert.equal((await exchange(assistant, second.token, "tools/list", {})).status, 401);
});

const oldRevision = "a".repeat(64);
const newRevision = "b".repeat(64);
const sharedFixture = {
  owner: "private-owner",
  revision: oldRevision,
  hidden: "must not be returned",
};

test("read-only hosted MCP returns only browser-supported health, usage and guest counts", async () => {
  for (const kind of ["ikev2", "native", "pair"]) {
    const assistant = createPilotAssistant(origin);
    const supported = {
      health: { services: { vpn: true, filter: false, resolver: true, firewall: true, ...sharedFixture } },
      usage: { usage: { available: true, sessions: 2, upload: 10, download: 12, ...sharedFixture } },
      protocolUsage: { usage: { available: true, kind: "traffic", scope: "daemon", profiles: null,
        upload: 20, download: 30, ...sharedFixture } },
      guests: { ...sharedFixture, guests: ["private-guest"] },
      protocolUsers: { ...sharedFixture, users: ["private-owner", "private-guest"] },
      pairManage: { ...sharedFixture, users: ["private-owner", "private-guest"],
        entryHealthy: true, exitHealthy: false, dnsHealthy: true },
      pairStatus: { state: "installed" },
    };
    const service = {
      get: () => kind === "native" ? { state: "protocolInstalled", method: "awg" } : { state: "installed" },
      async post(input, token) {
        assert.equal(token, session);
        assert.deepEqual(Object.keys(input), ["action"]);
        assert.ok(Object.hasOwn(supported, input.action));
        return supported[input.action];
      },
    };
    const response = await authorize(assistant, service, "create", "", {
      "x-rookstride-assistant-mode": kind === "pair" ? "pair" : "single",
    });
    const { token } = await response.json();
    const list = (await (await exchange(assistant, token, "tools/list", {})).json()).result.tools;
    assert.ok(list.every(({ annotations }) => annotations.readOnlyHint));
    assert.equal(list.some(({ name }) => name === "vpn_health"), kind !== "native");
    assert.equal(list.some(({ name }) => name === "vpn_usage"), kind !== "pair");
    const call = async (name) => JSON.parse((await (await exchange(assistant, token, "tools/call", {
      name, arguments: {},
    })).json()).result.content[0].text);
    assert.deepEqual(await call("vpn_guest_count"), { guests: 1 });
    if (kind === "ikev2") {
      assert.deepEqual(await call("vpn_health"), { vpn: true, filter: false, resolver: true, firewall: true });
      assert.deepEqual(await call("vpn_usage"), { available: true, sessions: 2, upload: 10, download: 12 });
    } else if (kind === "native") {
      assert.deepEqual(await call("vpn_usage"), { available: true, kind: "traffic", scope: "daemon", profiles: null,
        upload: 20, download: 30 });
      supported.protocolUsage = { usage: { available: false, ...sharedFixture } };
      assert.deepEqual(await call("vpn_usage"), { available: false });
    } else {
      assert.deepEqual(await call("vpn_health"), { entryHealthy: true, exitHealthy: false, dnsHealthy: true });
    }
  }
});

test("browser guest revocation approval limits MCP to one current login and roster revision", async () => {
  const cases = [
    { kind: "ikev2", action: "revoke", roster: "guests", users: "guests" },
    { kind: "native", action: "protocolRevoke", roster: "protocolUsers", users: "users" },
    { kind: "pair", action: "pairAccount", roster: "pairManage", users: "users" },
  ];
  for (const { kind, action, roster, users } of cases) {
    const assistant = createPilotAssistant(origin);
    const mode = kind === "pair" ? "pair" : "single";
    const selected = "test-guest";
    const items = users === "users" ? ["private-owner", selected, "other-guest"] : [selected, "other-guest"];
    const calls = [];
    let stale = false;
    const service = {
      get: () => kind === "native" ? { state: "protocolInstalled", method: "awg" } : { state: "installed" },
      async post(input, token) {
        assert.equal(token, session);
        if (input.action === "pairStatus") return { state: "installed" };
        if (input.action === roster) return { ...sharedFixture, [users]: items };
        calls.push(input);
        if (stale) throw new Error("private roster revision mismatch");
        return { ...sharedFixture, [users]: items.filter((item) => item !== selected), revision: newRevision,
          activeSessionsUncertain: kind === "ikev2" };
      },
    };
    const browser = (operation, permission, binding) => authorize(assistant, binding ?? service, operation, "", {
      "x-rookstride-assistant-mode": mode,
      ...(permission && { "x-rookstride-assistant-guest": permission }),
    });
    const review = await (await browser("review-guest")).json();
    assert.deepEqual(review.guests.map(({ login }) => login), ["test-guest", "other-guest"]);
    assert.doesNotMatch(JSON.stringify(review), /private-owner|must not be returned|aaaa/);
    const { option } = review.guests[0];
    const foreign = { ...service };
    assert.equal((await browser("create", option, foreign)).status, 409);
    assert.equal((await authorize(assistant, service, "create", "standard", {
      "x-rookstride-assistant-mode": mode, "x-rookstride-assistant-guest": option,
    })).status, 400);
    const { token } = await (await browser("create", option)).json();
    assert.equal((await browser("create", option)).status, 409);
    const call = async (tokenValue, args = {}) => (await exchange(assistant, tokenValue, "tools/call", {
      name: "apply_browser_approved_guest_revocation", arguments: args,
    })).json();
    const unexpected = await call(token, { login: "other-guest" });
    assert.ok(unexpected.error || unexpected.result.isError);
    assert.equal(calls.length, 0);
    const success = await call(token);
    assert.deepEqual(JSON.parse(success.result.content[0].text), { revoked: true,
      ...(kind === "ikev2" && { activeSessionsUncertain: true }) });
    assert.doesNotMatch(JSON.stringify(success), /test-guest|other-guest|private-owner|aaaa/);
    assert.equal((await call(token)).result.isError, true);
    const dispatch = { action, ...(kind === "pair" && { operation: "revoke" }),
      login: selected, revision: oldRevision, confirmed: true };
    assert.deepEqual(calls, [dispatch]);

    const nextReview = await (await browser("review-guest")).json();
    const { token: staleToken } = await (await browser("create", nextReview.guests[0].option)).json();
    stale = true;
    const changed = await call(staleToken);
    assert.equal(changed.result.isError, true);
    assert.doesNotMatch(JSON.stringify(changed), /revision mismatch|test-guest/);
    assert.equal((await call(staleToken)).result.isError, true);
    assert.deepEqual(calls, [dispatch, dispatch]);
  }
});

test("guest review options expire and replacing an MCP grant invalidates the previous token", async () => {
  let tick = 0;
  const assistant = createPilotAssistant(origin, () => tick);
  const service = {
    get: () => ({ state: "installed" }),
    async post(input) {
      assert.deepEqual(input, { action: "guests" });
      return { ...sharedFixture, guests: ["fixture-guest"] };
    },
  };
  const review = await (await authorize(assistant, service, "review-guest")).json();
  const approve = (option) => authorize(assistant, service, "create", "", {
    "x-rookstride-assistant-guest": option,
  });
  tick = review.expires;
  assert.equal((await approve(review.guests[0].option)).status, 409);
  const current = await (await authorize(assistant, service)).json();
  const fresh = await (await authorize(assistant, service, "review-guest")).json();
  assert.equal((await approve(fresh.guests[0].option)).status, 200);
  assert.equal((await exchange(assistant, current.token, "tools/list", {})).status, 401);
});
