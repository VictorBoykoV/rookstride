import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest


WEB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(WEB / "scripts"), str(WEB.parent / "server")]
from gateway_access import CONFIG_MARKER, HELPER, HELPER_LAUNCHER, SSH_CONFIG, SUDO_CONFIG, change_credential, inspect, issue_invitation
from scoped_access import Access, Denied, make_key, proof_message


class StandaloneAuthorityTests(unittest.TestCase):
    now = 1700000000
    address = "203.0.113.40"
    method = "openvpn"
    request = {"address": address, "method": method}
    instance = "1" * 32
    job = "2" * 32
    bundle = "3" * 64
    server = "server-fixture"
    deployment = "deployment-fixture"
    binding = "vpn-" + hashlib.sha256(f"{server}:{method}:{instance}".encode()).hexdigest()[:24]
    owner = "var/lib/rookstride-web-gateway/protocol.json"
    native = "var/lib/rookstride-single/openvpn/state.json"
    receipt = f"var/lib/rookstride-single/jobs/{job}/status.json"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.authority = self.root / "var/lib/rookstride-access"
        self.write(self.owner, {
            "instance": self.instance, "method": self.method, "job": self.job,
            "bundle": self.bundle, "address": self.address,
        })
        self.write(self.native, {
            "owner": "rookstride-single-v1", "server": self.address, "instance": self.instance,
            "protocol": self.method, "port": 1194, "users": ["private VPN login"],
        })
        self.write(self.receipt, {
            "state": "complete", "protocol": self.method,
            "bundle": self.bundle, "install_context": {"instance": self.instance},
        })

    def write(self, relative, value, mode=0o600):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        path.chmod(mode)

    def update(self, relative, **changes):
        self.write(relative, json.loads((self.root / relative).read_bytes()) | changes)

    def install(self, binding=True):
        self.write(SSH_CONFIG, CONFIG_MARKER + b"fixture\n", 0o644)
        self.write(SUDO_CONFIG, CONFIG_MARKER + b"fixture\n", 0o440)
        self.write(HELPER, b"fixture\n", 0o755)
        access = Access(path=self.authority)
        self.addCleanup(access.db.close)
        access.initialize(self.server, self.deployment, {"host": "private endpoint fixture"}, [{
            "kind": "protocol", "id": self.binding, "protocol": self.method,
            "instance": self.instance, "server_id": self.server, "deployment_id": self.deployment,
        }] if binding else [])
        for file in self.authority.iterdir():
            file.chmod(0o600)
        return access

    def device(self, access, name, role, scope, *, revoked_device=False, revoked_grant=False,
               revoked_credential=False, link=None):
        access.put("grant", f"grant-{name}", {
            "scope": scope, "role": role, "revoked": revoked_grant,
        })
        access.put("device", f"device-{name}", {
            "account": f"account-{name}", "grant_id": f"grant-{name}",
            "revoked": revoked_device, "public_key": "private-in-test-receipt",
        })
        access.put("credential", f"account-{name}", {
            "kind": "device", "revoked": revoked_credential,
            "device_id": f"device-{name}" if link is None else link,
        })

    def invitation(self, access, name, role, scope, *, expires=None, claimed=None,
                   revoked_invite=False, revoked_credential=False):
        access.put("invitation", f"invite-{name}", {
            "role": role, "scope": scope, "revoked": revoked_invite, "account": f"invite-account-{name}",
            "expires": self.now + 60 if expires is None else expires,
            "nonce": "private-enrollment-test-nonce", "claimed_device": claimed,
        })
        access.put("credential", f"invite-account-{name}", {
            "kind": "bootstrap", "invitation_id": f"invite-{name}", "revoked": revoked_credential,
        })

    def status(self, request=None):
        return inspect(self.request if request is None else request, self.root, os.getuid(), self.now)

    def native_invitation(self, access, digit, scope, claimed=None):
        ident, account = "inv-" + digit * 32, "rsb" + digit * 20
        access.put("invitation", ident, {
            "id": ident, "role": "viewer", "scope": scope, "revoked": False,
            "name": "Guest administrator", "account": account, "expires": int(time.time()) + 90,
            "nonce": "private-fixture", "claimed_device": claimed,
        })
        access.put("credential", account, {"kind": "bootstrap", "invitation_id": ident, "revoked": False})
        return ident, account

    def test_scoped_inventory_and_native_revocation_refuse_other_scopes_and_stale_replays(self):
        access = self.install()
        self.write(HELPER, HELPER_LAUNCHER, 0o755)
        self.write("opt/rookstride-access/scoped_access.py", b"fixture\n", 0o644)
        (self.root / "run").mkdir(mode=0o755)
        scope = {"kind": "protocol", "id": self.binding, "users": "own"}
        eligible, account = self.native_invitation(access, "a", scope)
        broader, _ = self.native_invitation(access, "b", {"kind": "server", "id": self.server, "users": "own"})
        claimed, _ = self.native_invitation(access, "c", scope, claimed="device-fixture")
        device, device_account = "dev-" + "d" * 32, "rsd" + "d" * 20
        access.put("device", device, {
            "id": device, "role": "user_manager", "name": "Fixture device", "revoked": False,
            "account": device_account, "grant_id": "grant-fixture", "public_key": "private-fixture",
        })
        access.put("grant", "grant-fixture", {"scope": scope, "role": "user_manager", "revoked": False})
        access.put("credential", device_account, {
            "kind": "device", "device_id": device, "revoked": False,
        })
        list_request = self.request | {"action": "inventory"}
        initial = list(access.db.iterdump())
        inventory = self.status(list_request)
        self.assertEqual(inventory["revision"], 1)
        self.assertEqual([entry["id"] for entry in inventory["entries"]], [device, eligible])
        self.assertNotIn("private-fixture", json.dumps(inventory))
        self.assertEqual(list(access.db.iterdump()), initial)
        revoked, forwarded = [], []
        access.system = SimpleNamespace(revoke=revoked.append)

        def dispatcher(command, input, **options):
            self.assertEqual(command, [str(self.root / HELPER)])
            self.assertTrue(options["capture_output"])
            self.assertNotIn("SUDO_USER", options["env"])
            self.assertNotIn("shell", options)
            payload = json.loads(input)
            forwarded.append(payload)
            native = access.request("@owner", payload)
            return SimpleNamespace(returncode=0, stdout=json.dumps({"ok": True, "result": native}).encode())

        request = self.request | {"action": "revoke", "kind": "invitation", "revision": 1}
        for denied, revision in ((broader, 1), (claimed, 1), (eligible, 2)):
            self.assertEqual(change_credential(request | {"id": denied, "revision": revision}, self.root,
                                    os.getuid(), dispatcher), {"state": "conflict"})
        self.assertEqual(forwarded, [])
        self.assertEqual(change_credential(request | {"id": eligible}, self.root, os.getuid(), dispatcher),
                         {"state": "revoked"})
        self.assertEqual(change_credential(request | {"id": eligible}, self.root, os.getuid(), dispatcher),
                         {"state": "conflict"})
        self.assertEqual(forwarded, [{
            "schema": 1, "operation": "invitations.revoke", "invitation_id": eligible,
            "expected_revision": 1, "object_id": self.binding,
        }])
        self.assertEqual(revoked, [account])
        self.assertFalse(access.get("invitation", broader)["revoked"])
        self.assertTrue(access.get("invitation", eligible)["revoked"])
        self.assertEqual(change_credential(request | {"kind": "device", "id": device, "revision": 2}, self.root,
                                os.getuid(), dispatcher), {"state": "revoked"})
        self.assertEqual(revoked, [account, device_account])
        self.assertEqual(self.status(list_request)["entries"], [])

    def test_issue_uses_authority_bootstrap_and_exact_checked_protocol_and_endpoint(self):
        access = self.install()
        self.write(HELPER, HELPER_LAUNCHER, 0o755)
        self.write("opt/rookstride-access/scoped_access.py", b"fixture", 0o644)
        (self.root / "run").mkdir(mode=0o755)
        access.system = SimpleNamespace(account=lambda *args: None)
        name = b"ssh-ed25519"
        wire = len(name).to_bytes(4, "big") + name + (32).to_bytes(4, "big") + bytes(32)
        pin = "SHA256:" + base64.b64encode(hashlib.sha256(wire).digest()).decode().rstrip("=")
        endpoint = {"host": self.address, "port": 2222, "fingerprint": pin,
                    "host_key": "ssh-ed25519 " + base64.b64encode(wire).decode()}
        config = access.get("meta", "config")
        access.put("meta", "config", config | {"endpoint": endpoint})
        target = {"address": self.address, "sshPort": 2222, "fingerprint": pin, "keyType": "ssh-ed25519"}
        binding = inspect(self.request | {"action": "binding"}, self.root, os.getuid(), target=target)
        self.assertEqual(binding, {"state": "enabled", "server": self.server, "object": self.binding, "revision": 1})
        request = {"action": "issue", "target": target, "method": self.method, "role": "viewer",
                   "name": "Example administrator", "binding": binding}
        calls = []
        def dispatcher(command, input, **options):
            self.assertEqual(command, [str(self.root / HELPER)])
            payload = json.loads(input)
            calls.append(payload)
            self.assertEqual(payload["scope"], {"kind": "protocol", "id": self.binding, "users": "own"})
            native = access.request("@owner", payload)
            return SimpleNamespace(returncode=0, stdout=json.dumps({"ok": True, "result": native}).encode())
        def issue(changes):
            return issue_invitation(request | changes, self.root, os.getuid(), dispatcher)
        for fields in ({"scope": {"kind": "server"}}, {"role": "owner"}, {"name": "a\nb"}):
            with self.assertRaises(ValueError): issue(fields)
        for changed in ({"sshPort": 22}, {"fingerprint": "SHA256:" + "B"*43}, {"keyType": "ecdsa-sha2-nistp256"}):
            self.assertEqual(issue({"target": target | changed}), {"state": "conflict"})
        self.assertEqual(issue({"binding": binding | {"object": "vpn-" + "0"*24}}), {"state": "conflict"})
        self.assertFalse(calls)
        result = issue({})
        self.assertEqual(result["state"], "issued")
        invitation = result["invitation"]
        self.assertEqual(invitation["role"], "viewer")
        self.assertEqual(invitation["endpoint"], endpoint)
        self.assertTrue(invitation["bootstrap"]["private_key"].startswith("-----BEGIN RSA PRIVATE KEY-----\n"))
        self.assertEqual(len(calls), 1)
        self.assertEqual(issue({}), {"state": "conflict"})
        challenge = access.request(invitation["bootstrap"]["account"], {"schema": 1, "operation": "enrollment.challenge"})
        self.assertEqual(invitation["invitation_id"], challenge["invitation_id"])
        self.assertLessEqual(invitation["expires"], time.time()+3600)
        self.assertNotIn("PRIVATE KEY", json.dumps(self.status(self.request | {"action":"inventory"})))
        self.assertEqual(self.status(self.request | {"action":"audit"})["events"][0]["operation"], "invitations.create")

    def test_activity_only_reports_bounded_supported_events_attributed_to_the_selected_instance(self):
        access = self.install()
        for i in range(43):
            access.db.execute("INSERT INTO audit(at,actor,operation,object_id,revision,result) VALUES(?,?,?,?,?,?)",
                              (self.now+i, "@owner", "usage.read", self.binding, 2, "allowed"))
        for obj, operation, actor, outcome in (("", "invitations.create", "@owner", "allowed"),
                ("another-vpn", "users.create", "@owner", "allowed"), (self.binding, "private.event", "@owner", "allowed"),
                (self.binding, "users.update", "PRIVATE-ACTOR", "allowed"), (self.binding, "users.list", "@owner", "private-outcome")):
            access.db.execute("INSERT INTO audit(at,actor,operation,object_id,revision,result) VALUES(?,?,?,?,?,?)",
                              (self.now, actor, operation, obj, 2, outcome))
        report = self.status(self.request | {"action": "audit"})
        self.assertTrue(report["truncated"])
        self.assertTrue(0 < len(report["events"]) <= 40)
        self.assertTrue(all(row["actor"] == "@owner" and row["operation"] == "usage.read" for row in report["events"]))
        self.assertEqual(report["events"][0]["at"], self.now+42)
        for secret in ("private", "PRIVATE", "another-vpn"):
            self.assertNotIn(secret, json.dumps(report))
        self.write("etc/rookstride-pair/manifest.json", {})
        with self.assertRaises(ValueError): self.status(self.request | {"action":"audit"})

    def test_role_change_preserves_the_current_protocol_scope_and_enforces_the_new_grant(self):
        access = self.install()
        self.write(HELPER, HELPER_LAUNCHER, 0o755)
        self.write("opt/rookstride-access/scoped_access.py", b"fixture\n", 0o644)
        (self.root / "run").mkdir(mode=0o755)
        scope = {"kind": "protocol", "id": self.binding, "users": "all"}
        access.system = SimpleNamespace(account=lambda *args: None)
        invite = access.request("@owner", {"schema": 1, "operation": "invitations.create",
                                           "role": "user_manager", "scope": scope, "expected_revision": 1})["invitation"]
        bootstrap = invite["bootstrap"]["account"]
        challenge = access.request(bootstrap, {"schema": 1, "operation": "enrollment.challenge"})
        self.assertEqual(challenge["invitation_id"], invite["invitation_id"])
        private, public = make_key()
        self.write("synthetic-device-key", private.encode())
        proof = proof_message({**challenge, "id": challenge["invitation_id"]}, public)
        signature = subprocess.check_output(["/usr/bin/openssl", "dgst", "-sha256", "-sign",
                                             str(self.root / "synthetic-device-key")], input=proof)
        enrollment = access.request(bootstrap, {"schema": 1, "operation": "enrollment.accept",
                                                "public_key": public, "signature": base64.b64encode(signature).decode()})
        device, account, grant = (enrollment[key] for key in ("device_id", "account", "grant_id"))
        saved_device = access.get("device", device)
        current_grant = access.get("grant", grant)
        revision = access.revision()
        vpn = (self.root / self.native).read_bytes()
        forwarded = []

        def dispatcher(command, input, **options):
            self.assertEqual(command, [str(self.root / HELPER)])
            payload = json.loads(input)
            forwarded.append(payload)
            native = access.request("@owner", payload)
            return SimpleNamespace(returncode=0, stdout=json.dumps({"ok": True, "result": native}).encode())

        request = self.request | {"action": "role", "kind": "device", "id": device,
                                  "revision": revision, "role": "viewer"}
        def run(details):
            return change_credential(details, self.root, os.getuid(), dispatcher)

        for invalid in ({"role": "owner"}, {"scope": scope}, {"kind": "invitation", "id": "inv-" + "b" * 32}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                run(request | invalid)
        for changed in ({"revision": revision - 1}, {"role": "user_manager"}, {"id": "dev-" + "b" * 32}):
            self.assertEqual(run(request | changed), {"state": "conflict"})
        access.put("grant", grant, current_grant | {"scope": {"kind": "server", "id": self.server, "users": "all"}})
        self.assertEqual(run(request), {"state": "conflict"})
        access.put("grant", grant, current_grant | {"id": "grant-" + "c" * 32})
        self.assertEqual(run(request), {"state": "conflict"})
        access.put("grant", grant, current_grant)
        access.put("device", "dev-" + "c" * 32, {"grant_id": grant})
        self.assertEqual(run(request), {"state": "conflict"})
        access.db.execute("DELETE FROM records WHERE kind=? AND id=?", ("device", "dev-" + "c" * 32))
        self.assertEqual(forwarded, [])
        self.assertIn("users.create", access.request(account, {"schema": 1, "operation": "capabilities"})["capabilities"])

        self.assertEqual(run(request), {"state": "updated"})
        self.assertEqual(run(request), {"state": "conflict"})
        self.assertEqual(forwarded, [{"schema": 1, "operation": "grants.update", "grant_id": grant,
                                      "role": "viewer", "scope": scope, "expected_revision": revision, "object_id": self.binding}])
        self.assertEqual(access.get("device", device), saved_device)
        self.assertEqual(access.get("grant", grant), current_grant | {"role": "viewer"})
        self.assertEqual((self.root / self.native).read_bytes(), vpn)
        with self.assertRaisesRegex(Denied, "does not permit"):
            access.request(account, {"schema": 1, "operation": "users.create", "object_id": self.binding})

    def test_counts_only_current_scope_credentials_and_does_not_write(self):
        access = self.install()
        protocol = {"kind": "protocol", "id": self.binding, "users": "own"}
        deployment = {"kind": "deployment", "id": self.deployment, "users": "all"}
        server = {"kind": "server", "id": self.server}
        other = {"kind": "server", "id": "other-server"}
        self.device(access, "manager", "user_manager", protocol)
        self.device(access, "viewer-deployment", "viewer", deployment)
        self.device(access, "viewer-server", "viewer", server)
        self.device(access, "other", "viewer", other)
        self.device(access, "foreign-protocol", "viewer", protocol | {"id": "another-instance"})
        self.device(access, "changed-link", "viewer", server, link="device-forged")
        self.device(access, "revoked-device", "viewer", server, revoked_device=True)
        self.device(access, "revoked-grant", "viewer", server, revoked_grant=True)
        self.device(access, "revoked-credential", "viewer", server, revoked_credential=True)
        self.invitation(access, "same-protocol", "infrastructure", protocol)
        self.invitation(access, "same-server", "viewer", server)
        self.invitation(access, "other-server", "viewer", other)
        self.invitation(access, "invalid-user-scope", "viewer", server | {"users": "owner"})
        self.invitation(access, "null-user-scope", "viewer", server | {"users": None})
        self.invitation(access, "bad-scope-kind", "viewer", server | {"kind": "global"})
        self.invitation(access, "claimed", "viewer", server, claimed="device-existing")
        self.invitation(access, "expired", "viewer", server, expires=self.now)
        self.invitation(access, "revoked-invitation", "viewer", server, revoked_invite=True)
        self.invitation(access, "revoked-bootstrap", "viewer", server, revoked_credential=True)

        records = list(access.db.iterdump())
        self.assertEqual(self.status(), {"state": "enabled", "roles": [
            {"role": "infrastructure", "devices": 0, "invitations": 1},
            {"role": "user_manager", "devices": 1, "invitations": 0},
            {"role": "viewer", "devices": 2, "invitations": 1},
        ]})
        self.assertEqual(list(access.db.iterdump()), records)
        self.assertEqual(access.revision(), 1)

    def test_distinguishes_absent_disabled_and_stale_registration(self):
        self.assertEqual(self.status(), {"state": "notEnabled"})
        access = self.install(binding=False)
        self.assertEqual(self.status(), {"state": "notRegistered"})
        access.put("meta", "config", access.get("meta", "config") | {"disabled": True})
        for relative in (SSH_CONFIG, SUDO_CONFIG, HELPER):
            (self.root / relative).unlink()
        self.assertEqual(self.status(), {"state": "disabled"})

    def test_refuses_wrong_address_ikev2_and_user_supplied_scope(self):
        for request in (self.request | {"address": "203.0.113.41"},
                        self.request | {"method": "ikev2"},
                        self.request | {"scope": "global"}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                self.status(request)

    def test_refuses_old_install_receipt_or_wrong_authority_binding(self):
        self.update(self.receipt, state="running")
        with self.assertRaises(ValueError):
            self.status()
        self.update(self.receipt, state="complete")
        access = self.install()
        access.put("object", self.binding, access.get("object", self.binding) | {"instance": "4" * 32})
        with self.assertRaises(ValueError):
            self.status()

    def test_refuses_pair_manifest_or_remnant_and_linked_authorities(self):
        access = self.install()
        manifest = "etc/rookstride-pair/manifest.json"
        self.write(manifest, {"version": 2})
        with self.assertRaises(ValueError):
            self.status()
        (self.root / manifest).unlink()
        self.update(self.native, pair_dns={"address": "192.0.2.10"})
        with self.assertRaises(ValueError):
            self.status()
        self.update(self.native, pair_dns=None)
        access.put("credential", "incoming", {"kind": "peer"})
        with self.assertRaises(ValueError):
            self.status()
        access.db.execute("DELETE FROM records WHERE kind='credential'")
        access.put("peer", "outgoing", {"private_key": "fixture never inspected"})
        with self.assertRaises(ValueError):
            self.status()

    def test_refuses_corrupt_or_untrusted_administration_files(self):
        access = self.install()
        database = self.authority / "authority.sqlite"
        database.chmod(0o644)
        with self.assertRaises(ValueError):
            self.status()
        database.chmod(0o600)
        ssh_config = self.root / SSH_CONFIG
        ssh_config.rename(ssh_config.with_suffix(".fixture"))
        ssh_config.symlink_to(ssh_config.with_suffix(".fixture"))
        with self.assertRaises(ValueError):
            self.status()
        ssh_config.unlink()
        ssh_config.with_suffix(".fixture").rename(ssh_config)
        access.db.execute("UPDATE records SET value='invalid' WHERE kind='meta'")
        with self.assertRaises(sqlite3.Error):
            self.status()


if __name__ == "__main__":
    unittest.main()
