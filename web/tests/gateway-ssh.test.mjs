import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer as createHttpServer } from "node:http";
import { Readable } from "node:stream";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { connect as connectSocket, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { gunzipSync } from "node:zlib";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import ssh2 from "ssh2";
import { discoverSshHostKey, executeGateway, openSsh, renewSshPassword, recipeFiles } from "../scripts/gateway-ssh.mjs";
import { createPilotAdminSignIn } from "../scripts/pilot-admin-sign-in.mjs";
import { loadPairRecipe } from "../scripts/pair-ssh.mjs";
import { createPairRuntime } from "../src/lib/pair-deployment.mjs";
import { createPairOperatorMcp } from "../src/lib/pair-operator-mcp.mjs";
import { createWorkbenchPair } from "../src/lib/workbench-pair.mjs";

test("the reviewed standalone VLESS DNS recipe preserves the pinned Double VPN archive", async () => {
  const recipe = await recipeFiles("single");
  const { candidateDigest } = await loadPairRecipe();
  await assert.rejects(loadPairRecipe("f".repeat(64)), /pair recipe/);
  await assert.rejects(loadPairRecipe("445261dd249dade8e65665df9fff4abf3facfa2a41f038ae427244a1b6c62691"), /pair recipe/);
  const { digest, archive } = await loadPairRecipe(candidateDigest);
  assert.equal(digest, "2391c81f8f6bd9d7e1a97fa728d23d1238a956e612e46931baef748999f9bfe7");
  const alpha14Digest = "7adff462e515e1646405707bc303b2ba07cbc824de84ebfe40199b82d98f3247";
  const alpha14 = await loadPairRecipe(alpha14Digest);
  assert.equal(alpha14.digest, alpha14Digest);
  assert.deepEqual((await loadPairRecipe()).archive, alpha14.archive);
  assert.notDeepEqual(alpha14.archive, archive);
  const legacyDigest = "299dabcf6f7ec144d3abd19b8f43a54cbe20a5c42496e32ee77b45dd19ad1780";
  const legacy = await loadPairRecipe(legacyDigest);
  assert.equal(legacy.digest, legacyDigest);
  assert.notDeepEqual(legacy.archive, alpha14.archive);
  assert.notDeepEqual(legacy.archive, archive);
  const pairFiles = new Map(JSON.parse(gunzipSync(archive)));
  const standaloneFiles = JSON.parse(gunzipSync(Buffer.from(recipe, "base64")));
  assert.equal(standaloneFiles["single/model_common.py"], pairFiles.get("single/model.py"));
  assert.equal(pairFiles.has("single/model_common.py"), false);

  const check = spawnSync("python3", ["-B", "-c", `
import base64, gzip, json, sys, tempfile
from pathlib import Path
from gateway_remote import GuardError, single_bundle, stage_files

archive = sys.stdin.read()
files = single_bundle(archive)
with tempfile.TemporaryDirectory() as directory:
    stage_files(Path(directory), files)
    sys.path.insert(0, str(Path(directory) / 'single'))
    import run, model_common

    model = run.model
    dns = {'address': '10.253.0.1', 'dns_port': 5354}
    route = {'tag': 'filtered-dns', 'protocol': 'freedom', 'settings': {'redirect': '10.253.0.1:5354'}}
    for method in ('xray', 'xhttp'):
        request = {'protocol': method, 'server': '192.0.2.1'}
        older = dict(model_common.validate(request), users=[], private='fixture', shortId='abcd', path='/vpn-test')
        installed = dict(older, **model.validate(request))
        legacy = model_common.xray_server(older, dns)
        assert model.xray_server(older, dns) == legacy
        assert model.xray_server(installed) == model_common.xray_server(installed)
        cfg = model.xray_server(installed, dns)
        assert route in cfg['outbounds']
        assert [item for item in cfg['outbounds'] if item['tag'] != 'filtered-dns'] == legacy['outbounds'][:-1]
        assert cfg['inbounds'] == legacy['inbounds']
        assert cfg['routing']['rules'][:2] == [
            {'type': 'field', 'network': 'tcp,udp', 'port': '53', 'outboundTag': 'filtered-dns'},
            {'type': 'field', 'network': 'tcp,udp', 'port': '853', 'outboundTag': 'block'},
        ]
        assert model.xray_server(dict(installed, pair_dns=dns), dns) == model_common.xray_server(dict(installed, pair_dns=dns), dns)

altered = json.loads(gzip.decompress(base64.b64decode(archive)))
altered['single/model.py'] = base64.b64encode(files['single/model.py'] + b'\\n').decode()
try:
    single_bundle(base64.b64encode(gzip.compress(json.dumps(altered).encode())).decode())
except GuardError:
    pass
else:
    raise AssertionError('A modified standalone model passed the archive pin')
`], { cwd: new URL("../scripts/", import.meta.url), input: recipe, encoding: "utf8", timeout: 5000 });
  assert.equal(check.status, 0, check.stderr);
});

async function fixtureHostKey(keyType = "ed25519") {
  // ssh2 1.17.0 drops leading zero bytes from generated Ed25519 public keys.
  const directory = await mkdtemp(join(tmpdir(), "rookstride-ssh-test-"));
  try {
    const keyPath = join(directory, "host");
    const generated = spawnSync(
      "ssh-keygen",
      [
        "-q",
        "-t",
        keyType,
        ...(keyType === "ecdsa" ? ["-b", "256"] : []),
        "-N",
        "",
        "-C",
        "rookstride-loopback-test",
        "-f",
        keyPath,
      ],
      { stdio: "ignore", timeout: 5000 },
    );
    if (generated.error) throw generated.error;
    assert.equal(
      generated.status,
      0,
      "Could not generate the loopback host key",
    );
    const [privateKey, publicKey] = await Promise.all([
      readFile(keyPath),
      readFile(`${keyPath}.pub`, "utf8"),
    ]);
    const fingerprint =
      "SHA256:" +
      createHash("sha256")
        .update(Buffer.from(publicKey.split(" ")[1], "base64"))
        .digest("base64")
        .replace(/=+$/, "");
    return { privateKey, fingerprint };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

async function sshFixture(t, reply, keyType, forward, { username = "root", onExec } = {}) {
  const { privateKey, fingerprint } = await fixtureHostKey(keyType);
  const password = randomBytes(24).toString("hex");
  const clients = new Set();
  const stats = { passwordAttempts: 0, accepted: 0, execs: [], forwarded: [] };
  const server = new ssh2.Server({ hostKeys: [privateKey] }, (peer) => {
    clients.add(peer);
    peer.on("error", () => {});
    peer.once("close", () => clients.delete(peer));
    peer.on("authentication", (auth) => {
      if (auth.method !== "password") return auth.reject(["password"]);
      stats.passwordAttempts++;
      if (auth.username !== username || auth.password !== password)
        return auth.reject();
      stats.accepted++;
      auth.accept();
    });
    peer.on("ready", () => {
      if (forward) peer.on("tcpip", (accept, reject, { destIP, destPort }) => {
        stats.forwarded.push([destIP, destPort]);
        const endpoint = forward(destIP, destPort);
        if (!endpoint) return reject();
        const socket = connectSocket({ host: "127.0.0.1", port: endpoint });
        socket.once("error", reject);
        socket.once("connect", () => {
          socket.removeListener("error", reject);
          const channel = accept();
          channel.on("close", () => socket.destroy());
          channel.on("error", () => socket.destroy());
          socket.on("error", () => channel.destroy());
          socket.pipe(channel).pipe(socket);
        });
      });
      peer.on("session", (accept) => {
        accept().on("exec", (acceptExec, _rejectExec, info) => {
          const channel = acceptExec();
          const chunks = [];
          channel.on("error", () => {});
          channel.on("data", (chunk) => chunks.push(chunk));
          onExec?.(info.command, channel);
          channel.once("end", () => {
            const rawInput = Buffer.concat(chunks);
            const call = {
              command: info.command,
              input: rawInput.toString("utf8"),
              rawInput,
            };
            stats.execs.push(call);
            reply?.(call, channel, peer);
          });
        });
      });
    });
  });
  const ready = once(server, "listening");
  server.listen(0, "127.0.0.1");
  await ready;
  t.after(async () => {
    for (const peer of clients) peer.end();
    await new Promise((resolve) => server.close(resolve));
  });
  return {
    stats,
    options: {
      address: "127.0.0.1",
      sshPort: server.address().port,
      password,
      fingerprint,
    },
  };
}

function complete(channel, data, code = 0) {
  channel.write(data);
  channel.exit(code);
  channel.end();
}

async function relayFixture(t, missed = "exit") {
  const pairId = "1".repeat(32);
  const digest = "2".repeat(64);
  const bridge = "3".repeat(64);
  const revision = "4".repeat(64);
  const roles = ["entry", "exit"];
  const nodes = {};
  const stats = {};
  for (const [index, role] of roles.entries()) {
    const receipt = ({ input }, channel) => {
      const { mode, request } = JSON.parse(input.split("\n")[1]);
      const result = mode === "probe" ? {
        machine: (index ? "b" : "a").repeat(64),
        os: "ubuntu", version: "24.04", owner: { pairId, bundle: digest, role },
      } : mode === "management" && request.action === "node" ? {
        pairId, role, bridge, topologyRevision: 1, healthy: true, dnsHealthy: true,
        owner: "owner", users: ["owner"], revision,
      } : null;
      complete(channel, JSON.stringify({ ok: true, result }));
    };
    const forward = (address, port) =>
      role !== missed && nodes[missed]?.address === address && nodes[missed]?.sshPort === port ? port : null;
    const fixture = await sshFixture(t, receipt, undefined, forward);
    nodes[role] = { ...fixture.options, ...(role === missed && { address: "127.0.0.2" }) };
    stats[role] = fixture.stats;
  }
  const refused = createServer();
  const listening = once(refused, "listening");
  refused.listen(0, "127.0.0.1");
  await listening;
  const refusedPort = refused.address().port;
  await new Promise((closed) => refused.close(closed));
  const settings = {
    eligibleTarget: () => true,
    loadRecipe: async () => ({ digest, archive: Buffer.alloc(0) }),
    connect: (node) => node.address === nodes[missed].address
      ? openSsh({ ...node, address: "127.0.0.1", sshPort: refusedPort })
      : openSsh(node),
  };
  return { nodes, stats, settings, pairId, revision };
}

for (const missed of ["entry", "exit"]) {
  test(`the workstation can reopen and manage a pinned pair with ${missed} reachable only through its peer`, { timeout: 36000 }, async (t) => {
    const { nodes, stats, settings, revision } = await relayFixture(t, missed);
    const { adoptPair: adopt, readPairManagement: manage } = createPairRuntime(settings);
    const caller = createWorkbenchPair({
      canReserve: () => true, validateNode: () => true, allowAdoptionRelay: true, adopt, manage,
      deny: (_status, message) => { throw new Error(message); },
    });
    const peer = missed === "entry" ? "exit" : "entry";
    await assert.rejects(adopt(nodes), { code: "ssh-unavailable" });
    assert.equal(stats[peer].forwarded.length, 0);
    assert.equal(stats[peer].execs.length, 0);
    const opened = await caller.post({ action: "pairAdopt", ...nodes });
    assert.equal(opened.state, "installed");
    assert.equal(opened.pair.login, "owner");
    await assert.rejects(caller.post({ action: "pairManage" }, "another-session"), { message: "sessionEnded" });
    assert.deepEqual(await caller.post({ action: "pairManage" }, opened.session), {
      owner: "owner", users: ["owner"], revision, entryHealthy: true, exitHealthy: true, dnsHealthy: true,
    });
    assert.deepEqual(stats[peer].forwarded, Array.from({ length: 2 }, () => [nodes[missed].address, nodes[missed].sshPort]));
    assert.equal(stats[missed].passwordAttempts, 2);
    assert.equal(stats[missed].execs.length, 4);
    await caller.post({ action: "pairClose" }, opened.session);
  });
}

test("a relayed mismatch withholds the target password and a direct authentication failure cannot fall back", { timeout: 36000 }, async (t) => {
  const { nodes, stats, settings } = await relayFixture(t);
  const wrongPin = "SHA256:" + randomBytes(32).toString("base64").replace(/=+$/, "");
  const runtime = createPairRuntime(settings);
  const direct = createPairRuntime({
    ...settings,
    connect: (node) => openSsh({ ...node, address: "127.0.0.1" }),
  });
  await assert.rejects(runtime.adoptPair({
    ...nodes, entry: { ...nodes.entry, fingerprint: wrongPin }, allowSshRelay: true,
  }), { code: "ssh-pin-mismatch" });
  assert.equal(stats.entry.passwordAttempts, 0);
  assert.equal(stats.entry.forwarded.length, 0);
  await assert.rejects(runtime.adoptPair({
    ...nodes, exit: { ...nodes.exit, fingerprint: wrongPin }, allowSshRelay: true,
  }), { code: "ssh-pin-mismatch" });
  assert.equal(stats.exit.passwordAttempts, 0);
  assert.deepEqual(stats.entry.forwarded, [[nodes.exit.address, nodes.exit.sshPort]]);
  assert.equal(stats.entry.execs.length, 0);
  assert.equal(stats.exit.execs.length, 0);
  await assert.rejects(direct.adoptPair({
    ...nodes, exit: { ...nodes.exit, password: "synthetic-rejected-password" }, allowSshRelay: true,
  }), { code: "ssh-unavailable" });
  assert.equal(stats.exit.passwordAttempts, 1);
  assert.equal(stats.entry.forwarded.length, 1);
  assert.equal(stats.entry.execs.length, 0);
  assert.equal(stats.exit.execs.length, 0);
});

test("local MCP reopens and reads the same owned pair through a pinned peer", { timeout: 36000 }, async (t) => {
  const { nodes, stats, settings } = await relayFixture(t);
  const service = createPairOperatorMcp(nodes, {}, createPairRuntime(settings), { allowAdoptionRelay: true });
  const [clientTransport, serviceTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "local-relay-fixture", version: "1" });
  await service.connect(serviceTransport);
  await client.connect(clientTransport);
  t.after(() => Promise.all([client.close(), service.close()]));
  const call = (name, args = {}) => client.callTool({ name, arguments: args });
  assert.equal((await call("read_pair")).isError, true);
  assert.equal((await call("inspect_pair", { login: "owner" })).isError, true);
  assert.equal(stats.entry.forwarded.length, 0);
  const opened = await call("open_pair");
  assert.equal(opened.structuredContent.state, "installed");
  const read = await call("read_pair");
  assert.equal(read.structuredContent.owner, "owner");
  for (const node of Object.values(nodes))
    assert.ok(!JSON.stringify([opened, read]).includes(node.password));
  assert.equal(stats.entry.forwarded.length, 2);
  assert.equal((await call("review_pair_remove")).isError, true);
  assert.equal(stats.entry.forwarded.length, 2);
});

test("discovery returns the offered key without authentication or remote commands", async (t) => {
  for (const [algorithm, keyType] of [
    ["ed25519", "ssh-ed25519"],
    ["ecdsa", "ecdsa-sha2-nistp256"],
  ]) {
    const { stats, options } = await sshFixture(t, undefined, algorithm);
    const { address, sshPort, fingerprint } = options;
    assert.deepEqual(await discoverSshHostKey({ address, sshPort }), { fingerprint, keyType });
    assert.equal(stats.passwordAttempts, 0);
    assert.equal(stats.execs.length, 0);
  }
});

test(
  "an unrecognized Ed25519 host key stops SSH before the password",
  { timeout: 10000 },
  async (t) => {
    const { stats, options } = await sshFixture(t);
    const other =
      "SHA256:" + randomBytes(32).toString("base64").replace(/=+$/, "");
    await assert.rejects(openSsh({ ...options, fingerprint: other }), {
      message: "pin",
    });
    assert.equal(stats.passwordAttempts, 0);
    assert.equal(stats.accepted, 0);
  },
);

test("Ubuntu recovery pins the replacement ECDSA key before authentication", { timeout: 15000 }, async (t) => {
  const { options, stats } = await sshFixture(t, (_call, channel) => {
    complete(channel, JSON.stringify({ job: "1".repeat(32), state: "complete", version: "24.04" }));
  }, "ecdsa");
  await assert.rejects(openSsh({
    ...options,
    keyType: "ecdsa-sha2-nistp256",
    fingerprint: "SHA256:" + randomBytes(32).toString("base64").replace(/=+$/, ""),
  }), { message: "pin" });
  assert.equal(stats.passwordAttempts, 0);
  const client = await openSsh({ ...options, keyType: "ecdsa-sha2-nistp256" });
  assert.equal(stats.passwordAttempts, 1);
  client.destroy();
});

test("a custom SSH user sends a sudo password only when prompted and waits for root before sending work", async (t) => {
  for (const mode of ["password", "passwordless", "denied"]) {
    const { stats, options } = await sshFixture(t, (_call, channel) => {
      complete(channel, JSON.stringify({ state: "ready" }));
    }, undefined, undefined, {
      username: "ubuntu",
      onExec(command, channel) {
        const prompt = command.match(/-p (rookstride-sudo-[a-f0-9]{32}) /)[1];
        const ready = command.match(/(rookstride-ready-[a-f0-9]{32})/)[1];
        assert(!command.includes(options.password));
        assert.match(command, /--preserve-env=SSH_CONNECTION/);
        if (mode === "denied") return complete(channel, "", 1);
        if (mode === "passwordless") {
          channel.write(ready + "\n");
        } else {
          channel.once("data", (chunk) => {
            assert.equal(chunk.toString(), options.password + "\n");
            channel.write(ready.slice(0, 10));
            channel.write(ready.slice(10) + "\n");
          });
          channel.stderr.write(prompt.slice(0, 10));
          channel.stderr.write(prompt.slice(10));
        }
      },
    });
    const target = { ...options, sshUser: "ubuntu" };
    await assert.rejects(openSsh({ ...target, fingerprint: "SHA256:" + "Z".repeat(43) }), { message: "pin" });
    assert.equal(stats.passwordAttempts, 0);
    if (mode === "denied") {
      await assert.rejects(openSsh(target), { message: "sudo" });
      assert.equal(stats.execs.length, 0);
      continue;
    }
    const client = await openSsh(target);
    try {
      assert.deepEqual(await executeGateway(client, { action: "inspect" }), { state: "ready" });
      const [probe, inspection] = stats.execs;
      assert.equal(probe.input, mode === "password" ? options.password + "\n" : "");
      const lines = inspection.input.trimEnd().split("\n");
      if (mode === "password") assert.equal(lines.shift(), options.password);
      assert.equal(lines.length, 2);
      assert.deepEqual(JSON.parse(lines[1]), { action: "inspect" });
    } finally {
      client.destroy();
    }
  }
});

test(
  "pinned SSH authenticates once and carries the runner and user input on stdin",
  { timeout: 10000 },
  async (t) => {
    const runner = await readFile(
      new URL("../scripts/gateway_remote.py", import.meta.url),
    );
    const { stats, options } = await sshFixture(t, (_call, channel) => {
      complete(channel, JSON.stringify({ state: "ready" }));
    });
    const client = await openSsh(options);
    try {
      const requests = [
        { action: "inspect" },
        {
          action: "grant",
          login: "sample-guest",
          vpnPassword: randomBytes(18).toString("hex"),
        },
      ];
      for (const request of requests)
        assert.deepEqual(await executeGateway(client, request), {
          state: "ready",
        });
      assert.equal(stats.passwordAttempts, 1);
      assert.equal(stats.accepted, 1);
      assert.equal(stats.execs.length, 2);
      assert.equal(stats.execs[0].command, stats.execs[1].command);
      assert.match(
        stats.execs[0].command,
        /^\/usr\/bin\/python3 -I -B -c "[^"\n]+"$/,
      );
      for (const [i, call] of stats.execs.entries()) {
        const lines = call.input.trimEnd().split("\n");
        assert.equal(lines.length, 2);
        assert.equal(Buffer.from(lines[0], "base64").equals(runner), true);
        assert.deepEqual(JSON.parse(lines[1]), requests[i]);
        assert.equal(call.command.includes(options.password), false);
        assert.equal(call.command.includes(requests[1].login), false);
        assert.equal(call.command.includes(requests[1].vpnPassword), false);
      }
    } finally {
      client.end();
    }
  },
);

test("runtime bytes travel separately from the bounded JSON request", { timeout: 10000 }, async (t) => {
  const { stats, options } = await sshFixture(t, (_call, channel) => {
    complete(channel, JSON.stringify({ state: "protocolRunning" }));
  });
  const client = await openSsh(options);
  try {
    const archive = Buffer.from([0, 13, 10, 255, 7, 2, 0, 10, 229]);
    const request = {
      action: "protocolApply",
      method: "hysteria2",
      runtimeArchitecture: "x86_64",
    };
    await executeGateway(client, request, archive);
    const { rawInput } = stats.execs[0];
    const start = rawInput.indexOf(10) + 1;
    const end = rawInput.indexOf(10, start);
    assert.deepEqual(JSON.parse(rawInput.subarray(start, end)), request);
    assert.deepEqual(rawInput.subarray(end + 1), archive);
    await assert.rejects(executeGateway(client, request, "not a buffer"), {
      message: "transport",
    });
    assert.equal(stats.execs.length, 1);
  } finally {
    client.end();
  }
});

test(
  "SSH command failures and interrupted channels return only a safe failure",
  { timeout: 15000 },
  async (t) => {
    const canary = randomBytes(16).toString("hex");
    const outcomes = [
      (channel) => complete(channel, JSON.stringify({ state: "installed" }), 1),
      (channel) => complete(channel, canary),
      (channel) => complete(channel, "x".repeat(32769)),
      (channel) => {
        channel.write('{"state":"installed"}');
        channel.end();
      },
      (_channel, peer) => peer.end(),
    ];
    const { options } = await sshFixture(t, (_call, channel, peer) => {
      channel.stderr.write(canary);
      outcomes.shift()(channel, peer);
    });
    const client = await openSsh(options);
    try {
      while (outcomes.length) {
        await assert.rejects(executeGateway(client, { action: "inspect" }), {
          message: "transport",
        });
      }
    } finally {
      client.end();
    }
  },
);

test(
  "the actual Python runner over SSH declines inspection on an unsupported local host",
  {
    skip:
      process.platform !== "darwin" &&
      (typeof process.getuid !== "function" || process.getuid() === 0),
    timeout: 15000,
  },
  async (t) => {
    let child;
    const { options } = await sshFixture(t, ({ command, input }, channel) => {
      // Execute only the Python bootstrap sent by the genuine client, with a read-only inspect action.
      const match = /^\/usr\/bin\/python3 -I -B -c "([^"\n]+)"$/.exec(command);
      if (!match || JSON.parse(input.split("\n")[1]).action !== "inspect")
        return complete(channel, "", 1);
      child = spawnSync("/usr/bin/python3", ["-I", "-B", "-c", match[1]], {
        input,
        encoding: "utf8",
        timeout: 5000,
      });
      complete(channel, child.stdout || "", child.status ?? 1);
    });
    const client = await openSsh(options);
    try {
      const result = await executeGateway(client, { action: "inspect" });
      assert.equal(child.status, 0);
      assert.equal(result.state, "unsupported");
      assert.match(result.message, /Ubuntu 22\.04, 24\.04 or 26\.04 LTS/);
    } finally {
      client.end();
    }
  },
);

test(
  "personal worker process carries approved install and guest operations over the pinned session",
  { timeout: 15000 },
  async (t) => {
    const { createGatewayService, startWorker } =
      await import("../src/lib/gateway-service.mjs");
    const { recipePaths, accountPaths } =
      await import("../src/lib/gateway-files.mjs");
    const { fileURLToPath } = await import("node:url");
    const { X509Certificate } = await import("node:crypto");
    const { rootCertificates } = await import("node:tls");
    const { setTimeout: delay } = await import("node:timers/promises");
    const revision = "1".repeat(64);
    const { options, stats } = await sshFixture(t, (call, channel) => {
      const request = JSON.parse(
        call.input.slice(call.input.indexOf("\n") + 1),
      );
      let result;
      if (request.action === "inspect")
        result = { state: "ready", os: "Ubuntu 24.04" };
      else if (request.action === "install") {
        assert.deepEqual(
          Object.keys(request.files).sort(),
          [...recipePaths].sort(),
        );
        result = { state: "installed" };
      } else {
        assert.deepEqual(
          Object.keys(request.files).sort(),
          [...accountPaths].sort(),
        );
        result =
          request.action === "profile"
            ? {
                profile: {
                  uuid: "4a9a5938-abca-4d49-a24d-098fcf7ef807",
                  type: "ikev2-eap",
                  local: { eap_id: request.login },
                  remote: {
                    addr: request.address,
                    id: request.address,
                    cert: new X509Certificate(rootCertificates[0]).raw.toString(
                      "base64",
                    ),
                  },
                },
              }
            : { owner: "owner", guests: ["friend"], revision };
      }
      complete(channel, JSON.stringify(result));
    });
    const previous = [
      process.env.ROOKSTRIDE_WEB_ROOT,
      process.env.ROOKSTRIDE_PERSONAL_WEB,
    ];
    process.env.ROOKSTRIDE_WEB_ROOT = fileURLToPath(
      new URL("../", import.meta.url),
    );
    process.env.ROOKSTRIDE_PERSONAL_WEB = "1";
    const app = createGatewayService(
      startWorker,
      (address) => address === "127.0.0.1",
    );
    let session;
    try {
      session = (await app.post({ action: "inspect", ...options })).session;
      await app.post(
        {
          action: "install",
          login: "owner",
          vpnPassword: "Test passphrase",
          confirmed: true,
        },
        session,
      );
      while (app.get(session).state === "running") await delay(10);
      assert.equal(app.get(session).state, "installed");
      assert.equal(
        (
          await app.post(
            {
              action: "grant",
              login: "friend",
              revision,
              vpnPassword: "Guest test.",
            },
            session,
          )
        ).owner,
        "owner",
      );
      const { profile } = await app.post(
        { action: "profile", login: "friend" },
        session,
      );
      assert.equal(profile.local.eap_id, "friend");
      assert.equal(stats.passwordAttempts, 1);
    } finally {
      if (session) await app.post({ action: "close" }, session);
      for (const [index, key] of [
        "ROOKSTRIDE_WEB_ROOT",
        "ROOKSTRIDE_PERSONAL_WEB",
      ].entries()) {
        if (previous[index] === undefined) delete process.env[key];
        else process.env[key] = previous[index];
      }
    }
  },
);

test("the restricted hosted worker sends the standalone recipe for a DNS settings read", async (t) => {
  const { startWorker } = await import("../src/lib/gateway-service.mjs");
  const { fileURLToPath } = await import("node:url");
  const filter = { presets: ["standard"], queries: 2, blocked: 1, protectionEnabled: true };
  const { options, stats } = await sshFixture(t, ({ input }, channel) => {
    const payload = JSON.parse(input.slice(input.indexOf("\n") + 1));
    const result = payload.action === "inspect"
      ? { state: "protocolInstalled", os: "Ubuntu 26.04", method: "xray", port: 443 }
      : filter;
    complete(channel, JSON.stringify(result));
  });
  const { address, sshPort, fingerprint } = options;
  const pilot = { current: { version: 1, address, sshPort, fingerprint } };
  const dir = fileURLToPath(new URL("../", import.meta.url));
  const worker = startWorker({ dir, pilot });
  try {
    await worker.request({ action: "inspect", ...options });
    assert.deepEqual(await worker.request({ action: "protocolFilter" }), filter);
    assert.equal(stats.execs.length, 2);
    const { input } = stats.execs[1];
    const { files, ...request } = JSON.parse(input.slice(input.indexOf("\n") + 1));
    assert.deepEqual(request, { action: "protocolFilter", address });
    assert.equal(files, await recipeFiles("single"));
  } finally {
    worker.stop();
  }
});

test("hosted administration checks and role changes require an enabled worker and its verified method", async (t) => {
  const { startWorker } = await import("../src/lib/gateway-service.mjs");
  const { fileURLToPath } = await import("node:url");
  const request = { action: "administrationStatus", method: "openvpn" };
  const roleRequest = {
    action: "administrationRole", method: "openvpn", kind: "device",
    id: "dev-" + "a".repeat(32), revision: 3, role: "viewer",
  };
  const { options, stats } = await sshFixture(t, ({ command, input }, channel) => {
    const payload = JSON.parse(input.slice(input.indexOf("\n") + 1));
    if (payload.action === "inspect") {
      complete(channel, JSON.stringify({
        state: "protocolInstalled", os: "Ubuntu 24.04", method: "openvpn", port: 1194,
      }));
      return;
    }
    assert.match(command, /rookstride-access-status/);
    if (payload.action === "role") {
      assert.deepEqual(payload, { ...roleRequest, action: "role", address: options.address });
      complete(channel, '{"state":"updated"}');
      return;
    }
    assert.deepEqual(payload, { address: options.address, method: "openvpn" });
    complete(channel, '{"state":"notRegistered"}');
  });
  const { address, sshPort, fingerprint } = options;
  const pilot = { current: { version: 1, address, sshPort, fingerprint } };
  const dir = fileURLToPath(new URL("../", import.meta.url));
  for (const scopedAdministration of [false, true]) {
    const worker = startWorker({ dir, pilot, scopedAdministration });
    try {
      await assert.rejects(worker.request(request));
      await assert.rejects(worker.request(roleRequest));
      await worker.request({ action: "inspect", ...options });
      const commands = stats.execs.length;
      await assert.rejects(worker.request({ ...request, method: "awg" }));
      await assert.rejects(worker.request({ ...request, address: "192.0.2.10" }));
      await assert.rejects(worker.request({ ...roleRequest, method: "awg" }));
      await assert.rejects(worker.request({ ...roleRequest, role: "owner" }));
      await assert.rejects(worker.request({ ...roleRequest, scope: "server" }));
      if (scopedAdministration) {
        assert.deepEqual(await worker.request(request), { state: "notRegistered" });
        assert.deepEqual(await worker.request(roleRequest), { state: "updated" });
      } else {
        await assert.rejects(worker.request(request));
        await assert.rejects(worker.request(roleRequest));
      }
      assert.equal(stats.execs.length, commands + (scopedAdministration ? 2 : 0));
    } finally {
      worker.stop();
    }
  }
});

test("delegated browser admission uses pinned key-only SSH with native challenge proof and scoped reads", async (t) => {
  const { privateKey, fingerprint } = await fixtureHostKey();
  const hostKey = "ssh-ed25519 " + ssh2.utils.parseKey(privateKey).getPublicSSH().toString("base64");
  const generateRsa = (type = "pkcs1") => generateKeyPairSync("rsa", {
    modulusLength: 3072, publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type, format: "pem" },
  }).privateKey;
  const bootstrap = generateRsa();
  const deviceKey = generateRsa("pkcs8");
  const publicKey = ssh2.utils.parseKey(bootstrap);
  const invitationId = "inv-" + "a".repeat(32);
  const nonce = "b".repeat(32);
  const serverId = "authority-fixture";
  const objectId = "vpn-" + "c".repeat(24);
  const scope = { kind: "protocol", id: objectId, users: "own" };
  const bootstrapAccount = "rsb" + "a".repeat(20);
  let clock = Date.now();
  const expires = Math.floor(clock / 1000) + 3600;
  let enrolled;
  let role = "user_manager";
  let revision = 2;
  let users = [{ login: "assigned-user", private: "redacted-fixture-data" }];
  let revoked = false;
  let loseReply = true;
  const operations = [];
  const authentication = [];
  const peers = new Set();
  const server = new ssh2.Server({ hostKeys: [privateKey] }, (peer) => {
    peers.add(peer);
    peer.once("close", () => peers.delete(peer));
    peer.on("error", () => {});
    let authenticated;
    peer.on("authentication", (auth) => {
      authentication.push([auth.method, auth.username]);
      const key = auth.username === bootstrapAccount ? publicKey
        : auth.username === enrolled?.account ? enrolled.key : null;
      if (auth.method !== "publickey" || !key || !auth.key.data.equals(key.getPublicSSH()) ||
          (auth.signature && key.verify(auth.blob, auth.signature, auth.hashAlgo) !== true)) {
        auth.reject(["publickey"]);
        return;
      }
      authenticated = auth.username;
      auth.accept();
    });
    peer.on("ready", () => peer.on("session", (accept) => accept().on("exec", (acceptExec, reject, info) => {
      assert.equal(info.command, "/usr/bin/sudo -n /usr/local/sbin/rookstride-access");
      const channel = acceptExec();
      const chunks = [];
      channel.on("error", () => {});
      channel.on("data", (chunk) => chunks.push(chunk));
      channel.on("end", () => {
        const incoming = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        assert.equal(incoming.schema, 1);
        operations.push([authenticated, incoming.operation]);
        let result;
        if (authenticated === bootstrapAccount && incoming.operation === "enrollment.challenge") {
          result = { invitation_id: invitationId, server_id: serverId, nonce, expires, scope };
        } else if (authenticated === bootstrapAccount && incoming.operation === "enrollment.accept") {
          const key = ssh2.utils.parseKey(incoming.public_key);
          const raw = key.getPublicSSH();
          const pin = createHash("sha256").update(raw).digest("base64").replace(/=+$/, "");
          const message = `rookstride-admin-enroll-v1\n${invitationId}\n${serverId}\n${nonce}\nSHA256:${pin}\n`;
          assert.equal(key.verify(Buffer.from(message), Buffer.from(incoming.signature, "base64"), "sha256"), true);
          const account = "rsd" + createHash("sha256").update(incoming.public_key).digest("hex").slice(0, 20);
          enrolled = { key, account };
          if (loseReply) {
            loseReply = false;
            peer.end();
            return;
          }
          result = { account, enrolled: true };
        } else if (!revoked && authenticated === enrolled?.account && incoming.operation === "capabilities") {
          result = { role, scope, capabilities: ["users.read", "usage.read", ...(role === "user_manager" ? ["users.revoke"] : [])],
            objects: [{ id: objectId, kind: "protocol", server_id: serverId, protocol: "openvpn", user_updates: { revoke: "restart-review" } }] };
        } else if (!revoked && authenticated === enrolled?.account && incoming.operation === "users.list") {
          assert.deepEqual(incoming, { schema: 1, operation: "users.list", object_id: objectId });
          result = { users };
        } else if (!revoked && authenticated === enrolled?.account && incoming.operation === "usage.read") {
          assert.equal(incoming.object_id, objectId);
          result = { estimated: true, monitoring_available: true, connections: [{ user: "private-name", upload: 10, download: 20 }] };
        } else if (!revoked && authenticated === enrolled?.account && incoming.operation === "users.revoke") {
          assert.equal(role, "user_manager");
          assert.equal(incoming.expected_revision, revision);
          assert.equal(incoming.acknowledge_restart, true);
          assert.equal(incoming.parameters.login, "assigned-user");
          assert.equal(incoming.object_id, objectId);
          assert.ok(incoming.operation_id);
          users = []; revision++;
          result = { revoked: true };
        }
        if (!result) {
          channel.exit(1);
          channel.end();
          return;
        }
        complete(channel, JSON.stringify({ ok: true, result: { ...result, schema: 1, revision } }));
      });
    })));
  });
  const ready = once(server, "listening");
  server.listen(0, "127.0.0.1");
  await ready;
  t.after(async () => {
    for (const peer of peers) peer.end();
    await new Promise((resolve) => server.close(resolve));
  });
  const target = { address: "127.0.0.1", sshPort: server.address().port, fingerprint };
  const invite = { purpose: "rookstride.admin.invitation", schema: 1, invitation_id: invitationId,
    server_id: serverId, expires, role, scope, bootstrap: { account: bootstrapAccount, private_key: bootstrap },
    endpoint: { host: target.address, port: target.sshPort, fingerprint, host_key: hostKey } };
  let held = false;
  const service = createPilotAdminSignIn({ now: () => clock, reserveTargets(addresses) {
    assert.deepEqual(addresses, [target.address]);
    if (held) return;
    held = true;
    return () => { held = false; };
  } });
  const post = (payload, pinned = target) => service.request(new Request("https://site.example/vpn/api", {
    method: "POST", headers: { "Content-Type": "application/json", "X-Rookstride-Delegated-Access": "1" },
    body: JSON.stringify(payload),
  }), pinned);
  const input = { action: "open", invite, deviceKey };
  assert.equal((await post({ ...input, action: "users.create" })).status, 400);
  assert.equal((await post(input, { ...target, fingerprint: "SHA256:" + "z".repeat(43) })).status, 403);
  assert.deepEqual(authentication, []);
  const changedPin = "SHA256:" + "z".repeat(43);
  assert.equal((await post({ ...input, invite: { ...invite, endpoint: { ...invite.endpoint, fingerprint: changedPin } } },
    { ...target, fingerprint: changedPin })).status, 403);
  assert.deepEqual(authentication, []);
  assert.equal((await post(input)).status, 403);
  assert.deepEqual(operations.map((entry) => entry[1]), ["enrollment.challenge", "enrollment.accept"]);
  clock = (expires + 1) * 1000;
  const response = await post(input);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { role: "user_manager", method: "openvpn", users: ["assigned-user"], truncated: false });
  assert.equal((await post({ ...input, action: "assistant" })).status, 400);
  const http = createHttpServer(async (incoming, outgoing) => {
    const request = new Request(url, { method: incoming.method, headers: incoming.headers,
      ...(incoming.method === "POST" && { body: Readable.toWeb(incoming), duplex: "half" }) });
    const result = await enabled.handleAssistant(request);
    outgoing.writeHead(result?.status ?? 404, Object.fromEntries(result?.headers ?? []));
    outgoing.end(result && Buffer.from(await result.arrayBuffer()));
  });
  http.listen(0, "127.0.0.1");
  await once(http, "listening");
  t.after(() => new Promise((done) => { http.close(done); http.closeAllConnections(); }));
  const url = new URL("http://127.0.0.1:" + http.address().port + "/vpn/api");
  const enabled = createPilotAdminSignIn({ now: () => clock, assistantOrigin: url, reserveTargets: () => () => {} });
  const issue = (approval) => enabled.request(new Request(url, { method: "POST", headers: {
    "Content-Type": "application/json", "X-Rookstride-Delegated-Access": "1",
  }, body: JSON.stringify({ ...input, action: "assistant", ...(approval && { approval }) }) }), target);
  const choice = { login: "assigned-user", revision, restart: true };
  assert.equal((await issue({ ...choice, revision: 1 })).status, 403);
  assert.equal((await issue({ ...choice, restart: false })).status, 403);
  const grant = await (await issue(choice)).json();
  const remote = new Client({ name: "delegated-test", version: "1" });
  await remote.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers: { authorization: "Bearer " + grant.token } } }));
  t.after(() => remote.close());
  assert.equal((await remote.listTools()).tools.length, 4);
  const call = async (name) => JSON.parse((await remote.callTool({ name, arguments: {} })).content[0].text);
  assert.deepEqual(await call("vpn_users"), { users: ["assigned-user"], truncated: false });
  assert.deepEqual(await call("vpn_usage"), { available: true, estimated: true, upload: 10, download: 20 });
  assert.deepEqual(await call("apply_approved_guest_revocation"), { revoked: true });
  assert.equal((await remote.listTools()).tools.length, 3);
  role = "viewer";
  await assert.rejects(remote.listTools(), { code: 401 });
  assert.equal((await issue(choice)).status, 403);
  const viewer = await (await issue()).json();
  const stop = await enabled.request(new Request(url, { method: "POST", headers: {
    "X-Rookstride-Delegated-Access": "1", "X-Rookstride-Delegated-Close": viewer.closeKey,
  } }), target);
  assert.equal(stop.status, 204);
  assert.equal((await fetch(url, { method: "POST", headers: { authorization: "Bearer " + viewer.token } })).status, 401);
  const refreshed = await post({ ...input, action: "refresh" });
  assert.equal((await refreshed.json()).role, "viewer");
  assert.equal((await post({ ...input, deviceKey: generateRsa("pkcs8") })).status, 403);
  revoked = true;
  assert.equal((await post({ ...input, action: "refresh" })).status, 403);
  assert.equal(operations.filter((entry) => entry[1] === "enrollment.accept").length, 1);
  assert(authentication.every(([kind, username]) => ["none", "publickey"].includes(kind) && /^rs[bd][a-f0-9]{20}$/.test(username)));
  assert.equal(held, false);
});

test("pinned mandatory password renewal recognizes forced OpenSSH, verifies fresh authentication and never repeats the change", async (t) => {
  const { privateKey, fingerprint } = await fixtureHostKey();
  const old = randomBytes(16).toString("hex"), replacement = randomBytes(16).toString("hex");
  let scenario, valid = old, changes = 0, inputs = 0, authAttempts = 0;
  const peers = new Set();
  const server = new ssh2.Server({ hostKeys: [privateKey] }, (peer) => {
    peers.add(peer);
    peer.on("error", () => {});
    peer.once("close", () => peers.delete(peer));
    peer.on("authentication", (auth) => {
      if (auth.method !== "password") return auth.reject(["password"]);
      authAttempts++;
      if (auth.username !== "operator" || auth.password !== valid) return auth.reject();
      if (scenario === "rfc" && valid === old) return auth.requestChange("Provider change required", (next) => {
        assert(next === replacement);
        valid = replacement;
        changes++;
        auth.accept();
      });
      auth.accept();
    });
    peer.on("session", (accept) => {
      let terminal = false;
      const session = accept();
      session.on("pty", (allow, _deny, info) => {
        assert.equal(info.term, "dumb");
        // ssh2 1.17 server fixtures omit zero-valued PTY modes when decoding.
        terminal = true;
        allow();
      });
      session.on("exec", (allow, _deny, { command }) => {
        const channel = allow();
        channel.on("error", () => {});
        if (!terminal) {
          if (valid === replacement) return complete(channel, "{}");
          channel.stderr.write("WARNING: Your password has expired.\nPassword change required but no TTY available.\n");
          return complete(channel, "", 1);
        }
        assert.equal(command, "/usr/bin/id -u");
        if (scenario === "working") return complete(channel, "1001");
        const line = "WARNING: Your password has expired.\r\n";
        channel.write(line + (scenario === "unknown" ? "Recovery code:" : "Current password:"));
        let step = 0;
        channel.on("data", (chunk) => {
          inputs++;
          const value = chunk.toString();
          assert(value === (step === 0 ? old : replacement) + "\n");
          if (++step === 1) {
            channel.write("\r\nNew pass");
            channel.write("word:");
          } else if (step === 2) {
            if (scenario === "interrupted") return peer.end();
            channel.write("\r\nRetype new UNIX password:");
          } else {
            changes++;
            valid = replacement;
            peer.end();
          }
        });
      });
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(async () => {
    for (const peer of peers) peer.end();
    await new Promise((resolve) => server.close(resolve));
  });
  const node = { address: "127.0.0.1", sshPort: server.address().port, fingerprint, sshUser: "operator", password: old };
  await assert.rejects(openSsh(node), { message: "ssh-expired" });
  const attempts = authAttempts;
  await assert.rejects(renewSshPassword({ ...node, fingerprint: "SHA256:" + "A".repeat(43) }, replacement), { message: "pin" });
  assert.equal(authAttempts, attempts);
  for (scenario of ["unknown", "working"]) {
    await assert.rejects(renewSshPassword(node, replacement), { message: "ssh-renewal-unsupported" });
    assert.equal(inputs, 0);
  }
  scenario = "interrupted";
  await assert.rejects(renewSshPassword(node, replacement), { message: "ssh-renewal-uncertain" });
  assert.equal(inputs, 2);
  assert.equal(changes, 0);
  scenario = "success";
  assert.deepEqual(await renewSshPassword(node, replacement), { state: "passwordVerified" });
  assert.equal(changes, 1);
  assert.equal(inputs, 5);
  scenario = "rfc";
  valid = old;
  await assert.rejects(openSsh(node), { message: "ssh-expired" });
  assert.equal(changes, 1);
  assert.deepEqual(await renewSshPassword(node, replacement), { state: "passwordVerified" });
  assert.equal(changes, 2);
  assert.equal(inputs, 5);
});
