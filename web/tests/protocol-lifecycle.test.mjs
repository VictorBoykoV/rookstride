import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { setImmediate } from "node:timers/promises";
import { rootCertificates } from "node:tls";
import test from "node:test";
import { handleGateway } from "../src/lib/gateway-http.mjs";
import { singleProtocolCatalog } from "../src/lib/gateway-input.mjs";
import { createGatewayService } from "../src/lib/gateway-service.mjs";
import { remainingInstallMinutes } from "../src/lib/install-estimate.mjs";
import { selectedVpnSignIn } from "../src/lib/connection-bundle.ts";

test("readable IKEv2 details bind one VPN account and retain the gateway certificate instructions", () => {
  const login = "reader", address = "vpn.example.org", password = "quote\": $1 🔑";
  const record = { type: "ikev2-eap", remote: { addr: address, port: 4500 }, local: { eap_id: login, shared_secret: password },
    sshPassword: "different-fixture", bridge: "unrelated-fixture" };
  const read = (original = record, manual) =>
    selectedVpnSignIn({ format: "ikev2", content: JSON.stringify(original), address, login }, manual);
  const result = read();
  assert.deepEqual(result, { protocol: "IKEv2", address, port: 4500, login, password, trust: "automatic" });
  assert.equal(read({ ...record, remote: { addr: address, cert: "fixture" } }).trust, "import");
  assert.equal(read({ ...record, local: { eap_id: login } }), undefined);
  assert.equal(read({ ...record, local: { eap_id: login } }, password).password, password);
  assert.equal(read(record, "old-remembered-password").password, password);
  assert.equal(read({ ...record, local: { eap_id: "other", shared_secret: password } }, password), undefined);
  assert.equal(read({ ...record, remote: { addr: "other.example.org" } }), undefined);
});

test("readable native details require the selected password-mode account and the Android format allowlist", () => {
  const address = "192.0.2.10", login = "guest", password = "fixture-user-pass";
  for (const format of ["openvpn", "hysteria2", "trusttunnel", "naive", "awg", "xray", "xhttp", "outline", "shadowsocks"]) {
    const config = "client\nremote 192.0.2.10 9443\nauth-user-pass\n";
    const definition = { schema: 1, protocol: format, access_mode: "password", server: address, port: 9443, login, password, config };
    const read = (value) => selectedVpnSignIn({ format, content: typeof value === "string" ? value : JSON.stringify(value), address, login });
    const supported = ["openvpn", "hysteria2", "trusttunnel", "naive"].includes(format);
    assert.deepEqual(read(definition), supported ? { protocol: singleProtocolCatalog[format].name, address, port: 9443, login, password, trust: "password" } : undefined);
    assert.equal(read({ ...definition, login: "another-user" }), undefined);
    assert.equal(read({ ...definition, access_mode: "profile" }), undefined);
    assert.equal(read({ ...definition, password: undefined, sshPassword: password }), undefined);
    assert.equal(read(config), undefined);
    if (format === "openvpn") assert.equal(read({ ...definition, config: config + "<key>fixture</key>" }), undefined);
  }
});

test("installation planning ranges narrow as the worker advances checkpoints", () => {
  for (const [kind, length] of [["ikev2", 3], ["native", 8], ["pair", 9]]) {
    let previous = remainingInstallMinutes(kind, 0);
    for (let checkpoint = 1; checkpoint < length; checkpoint++) {
      const range = remainingInstallMinutes(kind, checkpoint);
      assert.ok(range.low >= 1 && range.high >= range.low);
      assert.ok(range.low <= previous.low && range.high < previous.high);
      assert.deepEqual(remainingInstallMinutes(kind, checkpoint), range);
      previous = range;
    }
  }
  assert.deepEqual(remainingInstallMinutes("native", 1), { low: 2, high: 31 });
  assert.deepEqual(remainingInstallMinutes("native", 6), { low: 1, high: 3 });
});

const formats = {
  ikev2: "sswan",
  awg: "conf",
  xray: "txt",
  openvpn: "ovpn",
  xhttp: "txt",
  hysteria2: "rookvpn",
  outline: "rookvpn",
  shadowsocks: "rookvpn",
  trusttunnel: "rookvpn",
  naive: "rookvpn",
};
const address = "192.0.2.27";
const port = 8443;
const owner = "fixture-owner";
const guest = "fixture-guest";
const vpnPassword = "fixture-vpn-password";
const sshPassword = "fixture-ssh-password";
const ca = rootCertificates[0];
const identity = "00000000-0000-0000-0000-000000000001";

function nativeConfiguration(method, login) {
  const format = formats[method];
  if (format === "txt") {
    const type = method === "xray" ? "tcp" : "xhttp";
    return `vless://${identity}@${address}:${port}?security=reality&type=${type}#${login}`;
  }
  if (format === "conf") {
    return `[Interface]\n[Peer]\nEndpoint = ${address}:${port}`;
  }
  if (format === "ovpn") {
    const blocks = ["ca", "cert", "key", "tls-crypt"].map(
      (name) => `<${name}>\nnonfunctional-fixture\n</${name}>`,
    );
    return [
      `remote ${address} ${port}`,
      "verify-x509-name server name",
      ...blocks,
    ].join("\n");
  }
  return JSON.stringify({
    schema: 1,
    protocol: method,
    server: address,
    port,
    login,
    password: vpnPassword,
    certificate: ca,
    server_name: address,
    ...(method === "hysteria2" && { obfs: "fixture" }),
    ...(["outline", "shadowsocks"].includes(method) && {
      method: "fixture",
      path: "/fixture",
    }),
  });
}

test("each standalone method completes its browser HTTP lifecycle with an isolated worker fixture", async (context) => {
  assert.deepEqual(Object.keys(formats), [
    "ikev2",
    ...Object.keys(singleProtocolCatalog),
  ]);
  for (const [method, format] of Object.entries(formats)) {
    await context.test(method, async () => {
      const native = method !== "ikev2";
      const actions = [];
      let revision = "a".repeat(64);
      let guests = [];
      let level = "standard";
      let protectionEnabled = true;
      let stopped = 0;
      const roster = () => ({
        owner,
        revision,
        ...(native ? { users: [owner, ...guests] } : { guests }),
      });
      const service = createGatewayService(
        () => ({
          async request(input) {
            actions.push(input);
            switch (input.action) {
              case "inspect":
                return { state: "ready", os: "Ubuntu 24.04" };
              case "install":
                assert.deepEqual(input, {
                  action: "install",
                  login: owner,
                  vpnPassword,
                });
                return { state: "installed" };
              case "protocolReview":
                assert.deepEqual(input, {
                  action: "protocolReview",
                  login: owner,
                  method,
                });
                return { port };
              case "protocolApply":
                assert.deepEqual(input, {
                  action: "protocolApply",
                  login: owner,
                  port,
                  method,
                });
                return { state: "protocolRunning", method };
              case "protocolStatus":
                return { state: "protocolInstalled", method, port };
              case "guests":
              case "protocolUsers":
                return roster();
              case "grant":
              case "protocolGrant":
                if (input.revision !== revision) return { state: "conflict" };
                assert.equal(input.login, guest);
                if (!native) assert.equal(input.vpnPassword, vpnPassword);
                guests = [guest];
                revision = "b".repeat(64);
                return roster();
              case "revoke":
              case "protocolRevoke":
                if (input.revision !== revision) return { state: "conflict" };
                assert.equal(input.login, guest);
                guests = [];
                revision = "c".repeat(64);
                return roster();
              case "profile":
                return {
                  profile: {
                    type: "ikev2-eap",
                    uuid: identity,
                    remote: {
                      addr: address,
                      id: address,
                      cert: new X509Certificate(ca).raw.toString("base64"),
                    },
                    local: { eap_id: input.login },
                  },
                };
              case "protocolProfile":
                assert.equal(input.login, guest);
                return {
                  method,
                  port,
                  configuration: nativeConfiguration(method, guest),
                };
              case "filter":
              case "protocolFilter":
                level = input.level ?? level;
                protectionEnabled = input.enabled ?? protectionEnabled;
                return {
                  presets: [level],
                  queries: 12,
                  blocked: 3,
                  ...(native && { protectionEnabled }),
                };
              case "usage":
                return { available: true, sessions: 1, upload: 4, download: 8 };
              case "protocolUsage":
                return {
                  available: true,
                  kind: "traffic",
                  scope: "daemon",
                  profiles: null,
                  upload: 4,
                  download: 8,
                };
              case "removeReview":
              case "protocolRemoveReview":
                return { token: "d".repeat(64) };
              case "removeApply":
              case "protocolRemoveApply":
                assert.equal(input.token, "d".repeat(64));
                assert.equal(input.confirmation, "DELETE VPN");
                return { state: "removed" };
              default:
                assert.fail(input.action);
            }
          },
          stop() {
            stopped++;
          },
        }),
        (target) => target === address,
      );

      let session;
      async function request(body, expectedStatus = 200, token = session) {
        const headers = {
          ...(token && { Authorization: `Bearer ${token}` }),
          ...(body && { "Content-Type": "application/json" }),
        };
        const response = await handleGateway(
          new Request("http://localhost:3100/api/gateway", {
            method: body ? "POST" : "GET",
            headers,
            ...(body && { body: JSON.stringify(body) }),
          }),
          service,
        );
        assert.equal(response.headers.get("Cache-Control"), "no-store");
        assert.equal(
          response.status,
          expectedStatus,
          await response.clone().text(),
        );
        return response;
      }
      const post = async (body, status) => (await request(body, status)).json();

      ({ session } = await post({
        action: "inspect",
        address,
        sshPort: 22,
        password: sshPassword,
        fingerprint: `SHA256:${"A".repeat(43)}`,
      }));
      try {
        const profile = {
          action: native ? "protocolProfile" : "profile",
          login: guest,
        };
        const denied = await request(profile, 401, "z".repeat(43));
        assert.equal((await denied.json()).messageKey, "sessionEnded");
        assert.equal(
          (await post(profile, 409)).messageKey,
          "verifiedSessionRequired",
        );
        const installAction = native ? "protocolApply" : "install";
        const install = native
          ? {
              action: installAction,
              confirmed: true,
              review: (
                await post({ action: "protocolReview", method, login: owner })
              ).review,
            }
          : {
              action: installAction,
              confirmed: true,
              login: owner,
              vpnPassword,
            };
        await post(install);
        await post(install);
        await setImmediate();
        const ready = native
          ? await post({ action: "protocolStatus" })
          : await (await request()).json();
        assert.equal(ready.state, native ? "protocolInstalled" : "installed");
        if (native) assert.equal(ready.method, method);
        assert.equal(
          actions.filter(({ action }) => action === installAction).length,
          1,
        );

        const list = { action: native ? "protocolUsers" : "guests" };
        const first = await post(list);
        const grant = {
          action: native ? "protocolGrant" : "grant",
          login: guest,
          revision: first.revision,
          ...(!native && { vpnPassword }),
        };
        const added = await post(grant);
        assert.ok((added.users ?? added.guests).includes(guest));
        assert.equal((await post(grant, 409)).messageKey, "rosterChanged");
        const download = await request(profile);
        assert.equal(
          download.headers.get("Content-Type"),
          "application/octet-stream",
        );
        assert.equal(
          download.headers.get("Content-Disposition"),
          `attachment; filename="${native ? `rookstride-${guest}` : "rookstride"}.${format}"`,
        );
        if (native)
          assert.equal(
            await download.text(),
            nativeConfiguration(method, guest) + "\n",
          );
        else assert.equal((await download.json()).local.eap_id, guest);
        const revoked = await post({
          action: native ? "protocolRevoke" : "revoke",
          login: guest,
          revision: added.revision,
          confirmed: true,
        });
        assert.equal((revoked.users ?? revoked.guests).includes(guest), false);

        const filterAction = native ? "protocolFilter" : "filter";
        assert.deepEqual(
          (await post({ action: filterAction })).filtering.presets,
          ["standard"],
        );
        assert.deepEqual(
          (
            await post({
              action: filterAction,
              level: "strong",
              confirmed: true,
            })
          ).filtering.presets,
          ["strong"],
        );
        if (native) {
          for (const enabled of [false, true]) {
            assert.equal(
              (await post({ action: filterAction, enabled, confirmed: true }))
                .filtering.protectionEnabled,
              enabled,
            );
          }
        }
        assert.equal(
          (await post({ action: native ? "protocolUsage" : "usage" })).usage
            .download,
          8,
        );

        const { review } = await post({ action: "removeReview" });
        const remove = {
          action: "removeApply",
          review,
          confirmation: "DELETE VPN",
        };
        await post(remove);
        await post(remove);
        await setImmediate();
        assert.equal((await (await request()).json()).state, "removed");
        assert.equal(
          actions.filter(
            ({ action }) =>
              action === (native ? "protocolRemoveApply" : "removeApply"),
          ).length,
          1,
        );
      } finally {
        await post({ action: "close" });
      }
      await request(undefined, 401);
      assert.equal(stopped, 1);
    });
  }
});
