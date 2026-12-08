"""Exercise guards locally using source files and fake target observations only."""
import base64
import contextlib
import datetime
import gzip
from copy import deepcopy
import hashlib
import io
import re
import sqlite3
import sys
import importlib.util
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

WEB = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("fixed_gateway", WEB / "scripts/gateway_remote.py")
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)
pair_spec = importlib.util.spec_from_file_location("fixed_pair", WEB / "scripts/pair_remote.py")
pair_remote = importlib.util.module_from_spec(pair_spec)
pair_spec.loader.exec_module(pair_remote)


class PairWrapperGuards(unittest.TestCase):
    ports = {"awg": 51820, "ikev2": 500, "openvpn": 1194, "xray": 443, "xhttp": 443,
             "hysteria2": 443, "outline": 443, "shadowsocks": 443, "trusttunnel": 443, "naive": 443}

    def envelope(self, exit_protocol="openvpn", role="exit", entry_protocol="awg"):
        return {"pair": "a" * 32, "role": role, "server": "192.0.2.17", "exit_host": "198.51.100.18",
                "engine": "native-v2", "entry_protocol": entry_protocol, "exit_protocol": exit_protocol,
                "vpn_port": self.ports[entry_protocol],
                "tunnel_port": 443 if exit_protocol == "awg" else self.ports[exit_protocol]}

    def test_entry_traffic_excludes_unmanaged_accounts_and_invalid_samples(self):
        plan = self.envelope(role="entry")
        status = {"protocol": "awg", "running": True, "monitoring_available": True,
                  "connections": [{"user": "alice", "upload": 10, "download": 4},
                                  {"user": "private-bridge", "upload": 12, "download": 2},
                                  {"user": "alice", "upload": 3, "download": 7}]}
        api = Mock()
        api.action.return_value = status
        with patch.object(pair_remote, "account_view", return_value={"users": ["alice"]}):
            self.assertEqual(pair_remote.entry_traffic(plan, {}, api), {"available": True, "scope": "interface",
                             "accounts": [{"login": "alice", "upload": 13, "download": 11}]})
            status["connections"][0]["download"] = -1
            self.assertEqual(pair_remote.entry_traffic(plan, {}, api), {"available": False})
            status.update(monitoring_available=False, connections=[])
            self.assertEqual(pair_remote.entry_traffic(plan, {}, api), {"available": False})

    def test_runtime_identity_exposes_only_bounded_installed_digests(self):
        engine = Mock(GROUPS={'xray': ('xray', 'xhttp')})
        engine.snapshot.return_value = {'private_state': 'internal'}
        engine.current_versions.return_value = ['sha256:' + 'a' * 64]
        self.assertEqual(pair_remote.runtime_identity(engine, 'xhttp'), {'hashes': engine.current_versions.return_value})
        engine.snapshot.assert_called_once_with('xray')
        engine.current_versions.return_value = ['invalid package identifier']
        self.assertEqual(pair_remote.runtime_identity(engine, 'ikev2'), {'hashes': []})
        engine.GROUPS = {'routes': ('trusttunnel',), 'trusttunnel': ('trusttunnel',)}
        self.assertEqual(pair_remote.runtime_identity(engine, 'trusttunnel'), {'hashes': []})
        engine.snapshot.assert_called_with('trusttunnel')
        engine.snapshot.side_effect = ValueError('private diagnostic')
        self.assertEqual(pair_remote.runtime_identity(engine, 'xray'), {'hashes': []})

    def test_exit_filter_preserves_custom_or_changed_policy_and_verifies_update(self):
        provider = Mock()
        standard = {"enabled": True, "level": "standard"}
        strict = {"enabled": True, "level": "strict"}
        provider.filtering_api.return_value = {"num_dns_queries": 90, "num_blocked_filtering": 15}
        provider.validate_policy.side_effect = lambda value: value
        change = {"action": "filter-update", "before": standard, "after": strict}
        provider.filter_policy.side_effect = ValueError("custom filter")
        self.assertEqual(pair_remote.exit_filter(provider, {"action": "filter-read"}),
                         {"policy": None, "queries": 90, "blocked": 15})
        with self.assertRaisesRegex(pair_remote.PairRejected, "filter-changed"):
            pair_remote.exit_filter(provider, change)
        provider.filter_policy.side_effect = [strict, standard, strict]
        with self.assertRaisesRegex(pair_remote.PairRejected, "filter-changed"):
            pair_remote.exit_filter(provider, change)
        provider.apply_policy.assert_not_called()
        self.assertEqual(pair_remote.exit_filter(provider, change), {"policy": strict, "queries": 90, "blocked": 15})
        provider.apply_policy.assert_called_once_with(strict)

    def test_management_detection_requires_a_configured_owned_member_with_matching_local_address(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            with patch.object(gateway, "PAIR_MANIFEST", path), \
                 patch.object(gateway, "valid_address", side_effect=lambda ip: ip in ("192.0.2.17", "198.51.100.18")):
                self.assertIsNone(gateway.detect_pair_member("192.0.2.17"))
                path.touch()
                for role, address, peer in (("entry", "192.0.2.17", "198.51.100.18"),
                                            ("exit", "198.51.100.18", "192.0.2.17")):
                    manifest = {"configured": True, "plan": {**self.envelope(role=role), **gateway.PAIR_ROUTE_FIELDS}}
                    with patch.object(gateway, "read_pair_manifest", return_value=(b"", manifest)):
                        self.assertEqual(gateway.detect_pair_member(address),
                                         {"state": "pairDetected", "role": role, "peerAddress": peer})
                        self.assertIsNone(gateway.detect_pair_member(peer))
                        manifest["configured"] = False
                        self.assertIsNone(gateway.detect_pair_member(address))
                with patch.object(gateway, "read_pair_manifest", side_effect=gateway.GuardError):
                    self.assertIsNone(gateway.detect_pair_member("192.0.2.17"))

    def test_fresh_pair_envelopes_match_all_android_default_topologies(self):
        path = WEB.parent / "android/overlay/java/org/strongswan/android/rookstride/SingleProtocols.java"
        android_ports = {name: int(port) for name, port in re.findall(
            r'^\s*[A-Z][A-Z0-9_]*\("([a-z0-9]+)","[^"]+",(\d+),', path.read_text(), re.M
        )}
        self.assertEqual(android_ports, self.ports)
        self.assertEqual(gateway.PAIR_ENTRY_PORTS, android_ports)
        self.assertEqual(gateway.PAIR_EXIT_PORTS, {**android_ports, "awg": 443})

        def request(fields):
            payload = {"mode": "recipe", "bundle": "b" * 64,
                       "request": {"command": "preflight", **fields}}
            return pair_remote.run(io.BytesIO(json.dumps(payload).encode() + b"\n"))

        mixed = self.envelope()
        with patch.object(pair_remote.os, "geteuid", return_value=0), \
             patch.object(pair_remote, "owned", return_value=None), \
             patch.object(pair_remote, "unpack") as unpack, \
             patch.object(pair_remote, "execute", return_value={"ready": True}) as execute:
            for entry in android_ports:
                for exit_protocol in android_ports:
                    supported = self.envelope(exit_protocol, entry_protocol=entry)
                    self.assertEqual(request(supported), {"ready": True})
                    self.assertEqual(execute.call_args.args[1:], ("server/pair.py", {"command": "preflight", **supported}))
            for invalid in ({"tunnel_port": 443}, {"tunnel_port": 1194.0}, {"vpn_port": 1194},
                            {"entry_protocol": "openvpn"}, {"exit_protocol": "ikev2"},
                            {"exit_protocol": "unknown", "tunnel_port": 443}, {"entry_protocol": []},
                            {"access_mode": "password"}, {"route_table": 513},
                            {"exit_host": mixed["server"]}, {"server": ["invalid"]}):
                with self.subTest(invalid=invalid), self.assertRaises(pair_remote.PairRejected):
                    request({**mixed, **invalid})
            self.assertEqual(unpack.call_count, 100)
            self.assertEqual(execute.call_count, 100)

    def test_probe_adds_nondefault_methods_and_only_recognized_architectures(self):
        def contents(path, _maximum):
            if path == "/etc/machine-id":
                return b"a" * 32 + b"\n"
            return b'ID=ubuntu\nVERSION_ID="26.04"\n'

        awg = self.envelope("awg")
        manifest = {"version": 2, "bundle": "b" * 64, "plan": pair_remote.supported_plan(awg)}
        with (
            patch.object(pair_remote, "read", side_effect=contents),
            patch.object(pair_remote, "owned", return_value=manifest),
            patch.object(pair_remote.platform, "machine", return_value="aarch64") as machine,
        ):
            old = {"pairId": awg["pair"], "bundle": manifest["bundle"], "role": "exit", "resetting": False}
            self.assertEqual(pair_remote.probe()["owner"], old)
            for method in ("openvpn", "ikev2", "xray", "hysteria2"):
                manifest["plan"] = pair_remote.supported_plan(self.envelope(method, entry_protocol="naive"))
                proof = pair_remote.probe()
                self.assertEqual(proof["owner"], {**old, "entryProtocol": "naive", "exitProtocol": method})
                self.assertEqual(proof["runtimeArchitecture"], "aarch64")
            machine.return_value = "unexpected"
            self.assertNotIn("runtimeArchitecture", pair_remote.probe())
            manifest["plan"]["tunnel_port"] = 500
            with self.assertRaises(pair_remote.PairRejected):
                pair_remote.probe()

    def test_mixed_owned_exit_loads_openvpn_and_checks_certificate_bridge_shape(self):
        request = self.envelope()
        plan = pair_remote.supported_plan(request)
        expected = "b" * 64
        manifest = {"plan": plan, "jobs": {"bootstrap": "c" * 32, "configure": "d" * 32}}
        info = {"read_only": False, "bundle": expected, "plan": plan}
        lifecycle = SimpleNamespace(inspect=lambda: info, route_override=lambda _: None, records=lambda: [],
                                    read=lambda _: {"state": "complete"}, digest=Mock(return_value="bridge-digest"))
        state = {"protocol": "openvpn", "server": request["exit_host"], "port": 1194}
        transport = {"protocol": "openvpn", "profile": {"format": "openvpn", "content": "owned-fixture"}}
        native = SimpleNamespace(runtime=SimpleNamespace(load=Mock(return_value=state)),
                                 material=Mock(return_value=transport), validate_material=Mock())
        pair = SimpleNamespace(plan=lambda value: value, ident=lambda value: value, STATE=Path("/unused"))
        with patch.dict(sys.modules, {"native_pair": native, "lifecycle": lifecycle, "pair": pair}):
            self.assertEqual(pair_remote.managed_node(manifest, request, expected), (info, plan, state, "bridge-digest"))
            native.runtime.load.assert_called_once_with("openvpn")
            native.validate_material.assert_called_once_with({**plan, "role": "entry"}, transport)
            state["access_mode"] = "password"
            with self.assertRaises(pair_remote.PairRejected):
                pair_remote.managed_node(manifest, request, expected)

    def test_entry_accounts_use_the_selected_native_recipe_and_ike_requires_explicit_password(self):
        single = SimpleNamespace(action=Mock(return_value={"ok": True}))
        admin_profile = {"type": "ikev2-eap", "local": {"eap_id": "guest"}, "remote": {"cert": "fixture"}}
        admin = SimpleNamespace(profile=Mock(return_value=admin_profile), dispatch=Mock())
        with patch.dict(sys.modules, {"rookstride": SimpleNamespace(admin=admin)}):
            for method in self.ports.keys() - {"ikev2"}:
                for action, native_action in (("grant", "add-user"), ("revoke", "remove-user"), ("profile", "profile")):
                    result = pair_remote.account_action(method, action, "guest", {}, single)
                    self.assertEqual(result, {"ok": True})
                    single.action.assert_called_with({"protocol": method, "login": "guest", "action": native_action})
            single.action.reset_mock()
            password = "fixture-vpn-password"
            for method in self.ports.keys() - {"ikev2"}:
                pair_remote.account_action(method, "editLabel", "guest", {"field": "person", "value": "Mina"}, single)
                single.action.assert_called_with({"action": "edit-user", "protocol": method, "login": "guest", "person": "Mina"})
            single.action.reset_mock()
            pair_remote.account_action("ikev2", "editLabel", "guest", {"field": "device", "value": "Tablet"}, single)
            admin.dispatch.assert_called_with({"action": "edit-user", "login": "guest", "device": "Tablet"})
            pair_remote.account_action("ikev2", "rotate", "guest", {"password": password}, single)
            admin.dispatch.assert_called_with({"action": "edit-user", "login": "guest", "password": password})
            pair_remote.account_action("ikev2", "grant", "guest", {"password": password}, single)
            admin.dispatch.assert_called_with({"action": "add-user", "login": "guest", "password": password})
            pair_remote.account_action("ikev2", "revoke", "guest", {}, single)
            admin.dispatch.assert_called_with({"action": "remove-user", "login": "guest"})
            profile = pair_remote.account_action("ikev2", "profile", "guest", {}, single)
            self.assertEqual(profile["format"], "ikev2")
            self.assertEqual(profile["name"], "rookstride-guest.sswan")
            self.assertEqual(json.loads(profile["content"]), admin_profile)
            admin.profile.assert_called_once_with({"login": "guest"})
            admin.dispatch.reset_mock()
            for method, action, fields in (("ikev2", "grant", {}), ("ikev2", "revoke", {"password": password}),
                                           ("xhttp", "grant", {"password": password})):
                with self.assertRaisesRegex(ValueError, "account password"):
                    pair_remote.account_action(method, action, "guest", fields, single)
            single.action.assert_not_called()
            admin.dispatch.assert_not_called()

    def test_older_pair_uses_pinned_reader_only_for_selected_entry_account(self):
        import importlib.machinery
        source = (WEB.parent / "server/rookstride/admin.py").read_bytes()
        plan = pair_remote.supported_plan(self.envelope("ikev2", "entry", "ikev2"))
        manifest = {"version": 2, "plan": plan}
        fields = {**plan, "ownerReader": base64.b64encode(source).decode(), "includeVpnPassword": True}
        old_admin = SimpleNamespace(profile=lambda req: {"local": {"eap_id": req["login"]}, "remote": {"addr": plan["server"]}})
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root = Path(tmp)
            def mapped(path):
                return root / str(path).lstrip("/")
            def write(name, value):
                path = mapped(name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value)
            write("/usr/local/sbin/rookstride-admin", "fixture")
            write("/etc/single-vps-vpn/network.env", "PAIR_EXIT=NO\n")
            write("/etc/rookstride-pair/transport.json", json.dumps({"profile": {"login": "service"}}))
            write("/etc/ipsec.secrets", 'guest : EAP "first"\nservice : EAP "service-only"\n')
            sys.path.insert(0, str(WEB.parent / "server"))
            stack.callback(sys.path.remove, str(WEB.parent / "server"))
            from rookstride import admin as current
            execute = importlib.machinery.SourceFileLoader.exec_module
            def load(loader, module):
                execute(loader, module)
                if module.__name__ == "rookstride.owner_reader":
                    module.Path, module.SECRETS, module.PAIR_ROOT = mapped, mapped("/etc/ipsec.secrets"), mapped("/etc/rookstride-pair")
            temporary = tempfile.TemporaryDirectory
            stack.enter_context(patch.object(importlib.machinery.SourceFileLoader, "exec_module", load))
            stack.enter_context(patch.object(pair_remote.tempfile, "TemporaryDirectory", side_effect=lambda **kw: temporary(dir=root)))
            stack.enter_context(patch.object(pair_remote, "owned", return_value=manifest))
            stack.enter_context(patch.object(sys.modules["rookstride"], "admin", old_admin))
            def export(login, **changes):
                result = pair_remote.account_action("ikev2", "profile", login, {**fields, **changes}, None)
                return json.loads(result["content"])["local"]
            self.assertEqual(export("guest"), {"eap_id": "guest", "shared_secret": "first"})
            write("/etc/ipsec.secrets", 'guest : EAP "rotated elsewhere"\nservice : EAP "service-only"\n')
            self.assertEqual(export("guest")["shared_secret"], "rotated elsewhere")
            self.assertEqual(export("guest", includeVpnPassword=False), {"eap_id": "guest"})
            for login in ("service", "bridge-" + plan["pair"][:12]):
                with self.assertRaisesRegex(ValueError, "connects the servers"):
                    export(login)
            for change in ({"ownerReader": base64.b64encode(source + b"!").decode()}, {"role": "exit"}, {"server": plan["exit_host"]}):
                with self.assertRaises(pair_remote.PairRejected):
                    export("guest", **change)

    def test_only_verified_runtime_assets_stage_for_the_correct_pair_member(self):
        source = (WEB.parent / "single/routes-pins.json").read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(), gateway.PAIR_ROUTE_PINS_SHA256)
        assets = json.loads(source)["assets"]
        topology = self.envelope("openvpn", role="entry", entry_protocol="hysteria2")
        request = {"action": "pairRuntime", "address": topology["server"], "topology": topology,
                   "runtimeArchitecture": "aarch64", "routesPins": base64.b64encode(source).decode()}
        stream = io.BytesIO(b"fixture verified by the actual runtime installer")
        with (
            patch.object(gateway, "eligible_version", return_value="24.04"),
            patch.object(gateway, "resume_reinstall", return_value=None),
            patch.object(gateway, "valid_address", return_value=True),
            patch.object(gateway.platform, "machine", return_value="aarch64"),
            patch.object(gateway.os.path, "lexists", return_value=False),
            patch.object(gateway, "exclusive_pair_reinstall", contextlib.nullcontext),
            patch.object(gateway, "runtime_ready", return_value=True),
            patch.object(gateway, "install_route_runtime") as install,
        ):
            self.assertEqual(gateway.dispatch(request, stream), {"ready": True})
            install.assert_called_once_with(gateway.PAIR_ROUTE_WORKER_ROOT, assets["aarch64"], stream)
            install.reset_mock()
            check = {**request, "action": "pairRuntimeCheck"}
            self.assertEqual(gateway.dispatch(check), {"ready": True})
            with patch.object(gateway, "runtime_ready", return_value=False):
                self.assertEqual(gateway.dispatch(check), {"ready": False})
            with self.assertRaises(gateway.GuardError):
                gateway.dispatch(check, stream)
            unused_exit = {**request, "address": topology["exit_host"], "topology": {**topology, "role": "exit"}}
            for change in ({"address": topology["exit_host"]}, {"runtimeArchitecture": "x86_64"},
                           {"routesPins": base64.b64encode(source + b" ").decode()},
                           {"topology": {**topology, "tunnel_port": 443}}):
                with self.subTest(change=change.keys()), self.assertRaises(gateway.GuardError):
                    gateway.dispatch({**request, **change}, stream)
            with self.assertRaisesRegex(gateway.GuardError, "does not require"):
                gateway.dispatch(unused_exit, stream)
            with self.assertRaises(gateway.GuardError):
                gateway.dispatch(request, None)
            install.assert_not_called()

            worker_exit = self.envelope("trusttunnel", role="exit", entry_protocol="xhttp")
            for role in ("entry", "exit"):
                candidate = {**worker_exit, "role": role}
                address = candidate["server" if role == "entry" else "exit_host"]
                self.assertEqual(gateway.dispatch({**request, "address": address, "topology": candidate}, stream),
                                 {"ready": True})
            self.assertEqual(install.call_count, 2)

    def test_staging_rejects_mismatched_owned_pairs_and_never_repairs_a_live_changed_runtime(self):
        install = Mock()
        topology = self.envelope("trusttunnel", role="exit", entry_protocol="xhttp")
        source = (WEB.parent / "single/routes-pins.json").read_bytes()
        request = {"action": "pairRuntime", "address": topology["exit_host"], "topology": topology,
                   "runtimeArchitecture": "x86_64", "routesPins": base64.b64encode(source).decode()}
        original = {**topology, **gateway.PAIR_ROUTE_FIELDS}
        manifest = {"configured": False, "plan": original}
        with (
            patch.object(gateway, "valid_address", return_value=True),
            patch.object(gateway.platform, "machine", return_value="x86_64"),
            patch.object(gateway.os.path, "lexists", return_value=True),
            patch.object(gateway, "exclusive_pair_reinstall", contextlib.nullcontext),
            patch.object(gateway, "read_pair_manifest", return_value=(b"manifest", manifest)),
            patch.object(gateway, "runtime_ready", return_value=False),
            patch.object(gateway, "install_route_runtime", install),
        ):
            for different in ({"pair": "c" * 32}, {"entry_protocol": "xray"}):
                manifest["plan"] = {**original, **different}
                with self.assertRaises(gateway.Conflict):
                    gateway.stage_pair_runtime(request, io.BytesIO())
            manifest.update(configured=True, plan=original)
            with self.assertRaisesRegex(gateway.Conflict, "configured Double VPN runtime"):
                gateway.stage_pair_runtime(request, io.BytesIO())
            install.assert_not_called()

    def test_ike_health_uses_the_native_services_and_rejects_a_public_exit_state(self):
        request = self.envelope("ikev2")
        plan = pair_remote.supported_plan(request)
        expected = "b" * 64
        manifest = {"plan": plan, "jobs": {"bootstrap": "c" * 32, "configure": "d" * 32},
                    "version": 2, "bundle": expected}
        state = {"protocol": "ikev2", "server": plan["exit_host"], "port": 500, "access_mode": "profile"}
        info = {"read_only": False, "bundle": expected, "plan": plan}
        lifecycle = SimpleNamespace(inspect=lambda: info, route_override=lambda _: None, records=lambda: [],
                                    read=lambda _: {"state": "complete"}, digest=Mock(return_value="bridge-digest"))
        transport = {"protocol": "ikev2", "profile": {"identity": plan["exit_host"], "certificate": "fixture"}}
        native = SimpleNamespace(runtime=SimpleNamespace(load=Mock(), health=Mock()),
                                 material=Mock(return_value=transport), validate_material=Mock())
        pair = SimpleNamespace(plan=lambda value: value, ident=lambda value: value, STATE=Path("/unused"))
        ike = SimpleNamespace(state=Mock(return_value=state))
        raw_health = {"services": {"strongswan-starter": True, "adguardhome": False, "unbound": True}}
        admin = SimpleNamespace(health=Mock(return_value=raw_health))
        modules = {"native_pair": native, "recovery_ike": ike, "pair": pair,
                   "lifecycle": lifecycle, "rookstride": SimpleNamespace(admin=admin)}
        with patch.dict(sys.modules, modules):
            self.assertEqual(pair_remote.managed_node(manifest, request, expected), (info, plan, state, "bridge-digest"))
            ike.state.assert_called_once_with(plan)
            native.runtime.load.assert_not_called()
            native.validate_material.assert_called_once_with({**plan, "role": "entry"}, transport)
            self.assertEqual(pair_remote.node_health(plan, state)["services"],
                             {**raw_health["services"], "protocol": True, "adguard": False})
            self.assertNotIn("protocol", raw_health["services"])
            state["access_mode"] = "password"
            with self.assertRaises(pair_remote.PairRejected):
                pair_remote.managed_node(manifest, request, expected)

        payload = {"mode": "recipe", "bundle": expected, "request": {"command": "health", **request}}
        with (
            patch.object(pair_remote.os, "geteuid", return_value=0),
            patch.object(pair_remote, "owned", return_value=manifest),
            patch.object(pair_remote, "installed_digest"),
            patch.object(pair_remote, "execute", return_value=raw_health),
        ):
            result = pair_remote.run(io.BytesIO(json.dumps(payload).encode() + b"\n"))
            self.assertTrue(result["services"]["protocol"])
            self.assertFalse(result["services"]["adguard"])

    def test_snapshot_contract_binds_ike_certificate_generation_and_xray_protocol(self):
        plan = pair_remote.supported_plan(self.envelope("ikev2"))
        leaf = b"fixture server PEM"
        details = {"content": base64.b64encode(leaf).decode()}
        snapshot = {"plan": plan, "role": "exit", "identity_files": {"tls/server.pem": details},
                    "state": {"protocol": "ikev2", "access_mode": "profile",
                              "instance": hashlib.sha256(leaf).hexdigest()[:32]}}
        self.assertEqual(pair_remote.checked_snapshot(snapshot, plan), snapshot)
        for patch_state in ({"instance": "f" * 32}, {"access_mode": "password"}, {"protocol": "awg"}):
            changed = {**snapshot, "state": {**snapshot["state"], **patch_state}}
            with self.subTest(patch_state=patch_state), self.assertRaises(pair_remote.PairRejected):
                pair_remote.checked_snapshot(changed, plan)
        xray = pair_remote.supported_plan(self.envelope("xray"))
        xray_snapshot = {"plan": xray, "role": "exit", "state": {"protocol": "xray"}, "identity_files": {}}
        self.assertEqual(pair_remote.checked_snapshot(xray_snapshot, xray), xray_snapshot)
        with self.assertRaises(pair_remote.PairRejected):
            pair_remote.checked_snapshot(xray_snapshot, plan)

    def test_mixed_restore_receipts_recheck_owned_identity_without_replaying_the_restore(self):
        for method in ("openvpn", "ikev2", "xray"):
            with self.subTest(method=method):
                self.check_mixed_restore_receipts(method)

    def check_mixed_restore_receipts(self, method):
        expected = "b" * 64
        request = {**self.envelope(method), "action": "revision", "operation": "c" * 32,
                   "archiveDigest": "d" * 64, "revision": 2}
        plan = pair_remote.supported_plan(request)
        manifest = {"plan": plan, "bundle": expected, "version": 2, "configured": True,
                    "jobs": {"bootstrap": "c" * 32, "configure": "d" * 32}}
        leaf = b"fixture server PEM"
        instance = hashlib.sha256(leaf).hexdigest()[:32] if method == "ikev2" else "e" * 32
        state = {"protocol": method, "instance": instance, "access_mode": "profile", "users": [{}]}
        identity_files = {"tls/server.pem": {"content": base64.b64encode(leaf).decode()}} if method == "ikev2" else {}
        policy = {"enabled": True, "level": "standard"}
        snapshot = {"plan": plan, "role": "exit", "state": state.copy(),
                    "identity_files": identity_files, "filter_policy": policy}
        prior = {"state": "complete", "generation": instance,
                 "restored_identity": "f" * 64, "snapshot": "0" * 64}
        inventory = {"revision": 2, "entry_operation": request["operation"], "anchor": "a" * 64}
        lifecycle = SimpleNamespace(ROOT=Path("/unused"), read=lambda path: inventory if path.name == "inventory.json" else prior,
                                    anchor=lambda _: inventory["anchor"], digest=lambda _: prior["snapshot"])
        native = SimpleNamespace(runtime=SimpleNamespace(load=Mock(return_value=state)))
        ike = SimpleNamespace(state=Mock(return_value=state))
        recovery = SimpleNamespace(restored_identity=Mock(return_value=prior["restored_identity"]),
                                   validate=Mock(side_effect=lambda value: value), check_restored_service=Mock(),
                                   filter_policy=Mock(return_value=policy), dispatch=Mock())
        migration = SimpleNamespace(dispatch=Mock())
        pair = SimpleNamespace(plan=lambda value: value, ident=lambda value: value, STATE=Path("/unused"))
        modules = {"entry_migration": migration, "lifecycle": lifecycle, "native_pair": native,
                   "pair": pair, "recovery": recovery, "recovery_ike": ike}
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / "fixture.json"
            receipt.write_text(json.dumps(pair_remote.restore_binding(request, expected)))
            with patch.dict(sys.modules, modules), patch.object(sys, "path", sys.path.copy()), \
                 patch.object(pair_remote, "RESTORE_OPERATION", receipt), \
                 patch.object(pair_remote, "protected", side_effect=lambda path: path), \
                 patch.object(pair_remote, "owned", return_value=manifest), \
                 patch.object(pair_remote, "management_lock", contextlib.nullcontext), \
                 patch.object(pair_remote, "installed_digest") as installed:
                self.assertEqual(pair_remote.restore_operation(io.BytesIO(), request, expected), {"revision": 2})
                installed.assert_called_once_with(expected)
                if method == "ikev2":
                    ike.state.assert_called_once_with(plan)
                    native.runtime.load.assert_not_called()
                else:
                    native.runtime.load.assert_called_once_with(method)
                    ike.state.assert_not_called()
                migration.dispatch.assert_not_called()

                identity_request = {**request, "action": "identity", "snapshot": snapshot}
                self.assertEqual(pair_remote.restore_operation(io.BytesIO(), identity_request, expected),
                                 {"restored": True, "usage_generation": instance, "users": 1})
                recovery.check_restored_service.assert_called_once_with(state)
                recovery.dispatch.assert_not_called()
                recovery.filter_policy.return_value = {"enabled": False, "level": "standard"}
                with self.assertRaisesRegex(pair_remote.PairRejected, "restore-ownership-mismatch"):
                    pair_remote.restore_operation(io.BytesIO(), identity_request, expected)
                recovery.dispatch.assert_not_called()
                state["access_mode"] = "password"
                with self.assertRaisesRegex(pair_remote.PairRejected, "restore-ownership-mismatch"):
                    pair_remote.restore_operation(io.BytesIO(), request, expected)


class GatewayGuards(unittest.TestCase):
    def test_separately_managed_ike_components_refuse_review_and_apply(self):
        for marker in ("/etc/rookstride-pair", "/var/lib/rookstride/jobs", "/etc/single-vps-vpn/public-certificate.json"):
            with self.subTest(marker=marker), contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(gateway, "bundle"))
                stack.enter_context(patch.object(gateway, "exclusive_install", return_value=contextlib.nullcontext()))
                stack.enter_context(patch.object(gateway.tempfile, "TemporaryDirectory",
                                                 side_effect=lambda **_: contextlib.nullcontext("/fixture")))
                stack.enter_context(patch.object(gateway, "stage_files"))
                verify = stack.enter_context(patch.object(gateway, "verified_instance"))
                stack.enter_context(patch.object(gateway.os.path, "lexists", side_effect=lambda path: str(path) == marker))
                inventory = stack.enter_context(patch.object(gateway, "verified_native_siblings"))
                req = {"action": "removeReview", "address": "192.0.2.8", "files": {}}
                self.assertEqual(gateway.manage_lifecycle(req), {"state": "conflict", "reason": "separate-removal-ownership"})
                verify.assert_called_once_with(req["address"], require_active=False)
                with self.assertRaises(gateway.Conflict):
                    gateway.manage_lifecycle({**req, "action": "removeApply", "token": "a" * 64, "confirmation": "DELETE VPN"})
                inventory.assert_not_called()

    def test_verified_ike_inventory_on_reconnect(self):
        actual = {gateway.OWNER, gateway.OWNER / "verified.json"}
        with patch.object(gateway.os.path, "lexists", side_effect=lambda path: path in actual), \
             patch.object(gateway, "protocol_inventory", return_value={}), \
             patch.object(gateway, "verified_instance"):
            self.assertEqual(gateway.inspect("192.0.2.18")["installedMethods"], ["ikev2"])
            actual.add(gateway.SINGLE_STATE / "awg")
            partial = gateway.inspect("192.0.2.18")
            self.assertEqual(partial["state"], "installed")
            self.assertNotIn("installedMethods", partial)
            actual.add(gateway.OWNER / "protocol.pending")
            self.assertEqual(gateway.inspect("192.0.2.18")["state"], "occupied")

    def test_reused_ike_install_holds_an_interruption_marker_before_mutation(self):
        request = {"address": "192.0.2.8", "login": "owner", "vpnPassword": "sample-only", "files": {}}
        with tempfile.TemporaryDirectory() as tmp:
            owner = Path(tmp)
            fake = {"state": "removed"}
            with (
                patch.object(gateway, "OWNER", owner),
                patch.object(gateway, "bundle", return_value={}),
                patch.object(gateway, "exclusive_install", side_effect=contextlib.nullcontext),
                patch.object(gateway, "inspect", return_value=fake),
                patch.object(gateway, "guarded_ike_reuse", return_value=False) as reusable,
                patch.object(gateway.tempfile, "TemporaryDirectory", side_effect=OSError("fixture")),
            ):
                self.assertEqual(gateway.install(request)["state"], "occupied")
                self.assertFalse((owner / "ike.pending").exists())
                reusable.return_value = True
                with self.assertRaises(OSError):
                    gateway.install(request)
            self.assertTrue((owner / "ike.pending").is_file())
            with patch.object(gateway, "OWNER", owner), patch.object(gateway, "guarded_fresh") as fresh:
                self.assertEqual(gateway.inspect(request["address"])["state"], "occupied")
                fresh.assert_not_called()

    def test_ike_reuse_accepts_only_the_recorded_filter_bindings(self):
        filter_path = Path("/var/lib/rookstride-filter/state.json")
        record = {"owner": "rookstride-native-filter-v1", "address": "10.253.0.1",
                  "api_port": 3001, "dns_port": 5354}
        ssh = 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
        dns = 'udp UNCONN 0 0 10.253.0.1:5354 0.0.0.0:* users:(("AdGuardHome",pid=2,fd=6))'
        socket_list = ssh + "\n" + dns

        def response(args):
            if args[0] == "/usr/bin/ss":
                return socket_list
            if args[0] == "/usr/sbin/ip":
                return "[]"
            return "rookstride-filter.service loaded active running\n"

        with (
            patch.object(gateway.os.path, "lexists", side_effect=lambda path: path == filter_path),
            patch.object(gateway.Path, "glob", return_value=()),
            patch.object(gateway, "require_secure_directory"),
            patch.object(gateway, "read_owned", return_value=json.dumps(record).encode()),
            patch.object(gateway.subprocess, "run", return_value=SimpleNamespace(returncode=2)),
            patch.object(gateway.shutil, "which", return_value=None),
            patch.object(gateway, "run", side_effect=response),
            patch.dict(gateway.os.environ, {"SSH_CONNECTION": "192.0.2.1 55123 192.0.2.8 22"}),
        ):
            self.assertTrue(gateway.guarded_ike_reuse("192.0.2.8"))
            socket_list += "\n" + dns.replace("5354", "500")
            self.assertFalse(gateway.guarded_ike_reuse("192.0.2.8"))

    def test_ike_beside_openvpn_requires_its_own_dns_and_verified_listener(self):
        address = "192.0.2.8"
        filter_path = Path("/var/lib/rookstride-filter/state.json")
        state_path = gateway.SINGLE_STATE / "openvpn" / "state.json"
        instance = "c" * 32
        records = {
            filter_path: {"owner": "rookstride-native-filter-v1", "address": "10.253.0.1",
                          "api_port": 3001, "dns_port": 5354, "instance": instance},
            state_path: {"filtering": instance},
        }
        bindings = [
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
            'tcp LISTEN 0 128 0.0.0.0:1194 0.0.0.0:* users:(("docker-proxy",pid=2,fd=4))',
            'tcp LISTEN 0 128 127.0.0.1:3001 0.0.0.0:* users:(("AdGuardHome",pid=3,fd=5))',
            'tcp LISTEN 0 128 10.253.0.1:5354 0.0.0.0:* users:(("AdGuardHome",pid=3,fd=6))',
            'udp UNCONN 0 0 10.253.0.1:5354 0.0.0.0:* users:(("AdGuardHome",pid=3,fd=7))',
        ]
        def run(args):
            if args[0] == "/usr/bin/ss":
                return "\n".join(bindings)
            if args[0] == "/usr/sbin/ip":
                return "[]"
            return "rookstride-filter.service loaded active running\n"

        with (
            patch.object(gateway.os.path, "lexists", side_effect=lambda path: path in records),
            patch.object(gateway.Path, "glob", return_value=()),
            patch.object(gateway, "require_secure_directory"),
            patch.object(gateway, "read_owned", side_effect=lambda path, _: json.dumps(records[path]).encode()),
            patch.object(gateway.subprocess, "run", return_value=SimpleNamespace(returncode=2)),
            patch.object(gateway.shutil, "which", return_value=None),
            patch.object(gateway, "run", side_effect=run),
            patch.dict(gateway.os.environ, {"SSH_CONNECTION": "192.0.2.1 55123 192.0.2.8 22"}),
        ):
            native = {"openvpn": {"port": 1194}}
            self.assertTrue(gateway.guarded_ike_reuse(address, native))
            with patch.dict(records[state_path], {"filtering": "d" * 32}):
                self.assertFalse(gateway.guarded_ike_reuse(address, native))
            with patch.dict(records[filter_path], {"owner": "unknown"}):
                self.assertFalse(gateway.guarded_ike_reuse(address, native))
            bindings.append(bindings[-1].replace("10.253.0.1:5354", "0.0.0.0:53"))
            self.assertFalse(gateway.guarded_ike_reuse(address, native))
            bindings.pop()
            bindings[1] = bindings[1].replace("docker-proxy", "other")
            self.assertFalse(gateway.guarded_ike_reuse(address, native))

    def test_reviewed_pair_removal_allows_only_the_same_clear_server_to_be_reused(self):
        address = "192.0.2.8"
        machine = b"fixture-machine-id\n"
        receipt_path = gateway.OWNER / "pair.removed.json"
        receipt = {"version": 1, "address": address, "pair": "a" * 32,
                   "machine": gateway.hashlib.sha256(machine).hexdigest()}
        def response(command):
            if command[0] == "/usr/bin/systemctl":
                return services
            return json.dumps(routes)

        services = "docker.service loaded active running\n"
        routes = [{"dst": "172.17.0.0/16"}]
        with (
            patch.object(gateway, "valid_address", return_value=True),
            patch.object(gateway, "read_owned", return_value=json.dumps(receipt).encode()) as read,
            patch.object(gateway.Path, "read_bytes", return_value=machine),
            patch.object(gateway.os.path, "lexists", side_effect=lambda path: path == receipt_path),
            patch.object(gateway, "run", side_effect=response),
        ):
            self.assertTrue(gateway.removed_pair_available(address))
            self.assertFalse(gateway.removed_pair_available("192.0.2.9"))
            routes.append({"dst": str(gateway.POOL_NETWORKS[0])})
            self.assertFalse(gateway.removed_pair_available(address))
            routes.pop()
            services = "strongswan-starter.service loaded active running\n"
            self.assertFalse(gateway.removed_pair_available(address))
            services = "docker.service loaded active running\n"
            receipt["machine"] = "b" * 64
            read.return_value = json.dumps(receipt).encode()
            self.assertFalse(gateway.removed_pair_available(address))

    def test_usage_excludes_identities_and_inactive_sessions(self):
        active = {"state": "ESTABLISHED", "children": [{}], "upload": 10, "download": 36,
                  "user": "private", "endpoint": "192.0.2.3"}
        inactive = {**active, "state": "CONNECTING"}
        admin = SimpleNamespace(sessions=Mock(return_value=[]),
                                connections=Mock(return_value=[active, inactive]))
        self.assertEqual(gateway.live_ike_usage(admin), {
            "available": True, "sessions": 1, "upload": 10, "download": 36})
        admin.sessions.side_effect = OSError("local monitoring unavailable")
        self.assertEqual(gateway.live_ike_usage(admin), {"available": False})

    def test_session_controls_recheck_daemon_generation_before_targeted_disconnect(self):
        admin, guard, connection = Mock(), Mock(), Mock()
        admin.Vici.return_value = contextlib.nullcontext(connection)
        session = {"id": "7", "user": "owner", "state": "ESTABLISHED", "children": [1],
                   "age": 60, "vpn_addresses": ["10.252.0.4"], "endpoint": "198.51.100.9"}
        admin.connections.return_value = [session, dict(session, user="unrecognized"), dict(session, children=[])]
        connection.request.return_value = {"success": "yes"}
        with patch.object(gateway, "guest_inventory", return_value={"owner": "owner", "guests": []}), \
             patch.object(gateway, "history_recording", return_value=False), \
             patch.object(gateway, "daemon_generation", return_value=("boot", 97, "419")) as generation:
            report = gateway.ike_session_controls(admin, guard, {"action": "ikeSessionList"}, "owner")
            self.assertFalse(report["recording"])
            self.assertEqual(len(report["sessions"]), 1)
            row = report["sessions"][0]
            self.assertEqual(set(row), {"id", "addresses", "age", "login", "review"})
            disconnect = {"action": "ikeDisconnect", "id": "7", "review": row["review"]}
            generation.return_value = ("boot", 98, "420")
            self.assertEqual(gateway.ike_session_controls(admin, guard, disconnect, "owner"), {"state": "stale"})
            self.assertNotIn("terminate", [call.args[0] for call in connection.request.call_args_list])
            generation.return_value = ("boot", 97, "419")
            self.assertEqual(gateway.ike_session_controls(admin, guard, disconnect, "owner"), {"disconnected": True})
            connection.request.assert_called_with("terminate", {"ike-id": "7", "timeout": "5000"})
            guard.require_idle.assert_called()

    def test_history_switch_checks_existing_state_and_verifies_the_scoped_accounting_service(self):
        admin, guard = Mock(), Mock()
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(gateway, "guest_inventory", return_value={"owner": "owner", "guests": []}), \
             patch.object(gateway, "history_recording", side_effect=[None, True, False, True]):
            admin.STATE = Path(directory) / "absent"
            req = {"action": "ikeHistory", "enabled": True}
            for _ in range(2):
                self.assertEqual(gateway.ike_session_controls(admin, guard, req, "owner"), {"state": "stale"})
            admin.dispatch.assert_not_called()
            self.assertEqual(gateway.ike_session_controls(admin, guard, req, "owner"), {"enabled": True})
            admin.dispatch.assert_called_once_with({"action": "stats-toggle", "enabled": True})

    def test_ike_monthly_usage_reads_offline_accounts_without_changing_the_ledger(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "usage.db"
            month = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")
            with patch.object(gateway, "owned_file", side_effect=lambda file, _size: file.open("rb")):
                self.assertIsNone(gateway.monthly_ike_usage(root, {"offline"}))
                with contextlib.closing(sqlite3.connect(path)) as db, db:
                    db.execute("CREATE TABLE daily (user TEXT, day TEXT, upload INTEGER, download INTEGER)")
                    db.executemany("INSERT INTO daily VALUES (?,?,?,?)", [
                        ("offline", month + "-01", 3, 5), ("offline", month + "-02", 4, 8),
                        ("revoked", month + "-01", 17, 19), ("offline", "2000-01-01", 20, 30),
                    ])
                before = path.read_bytes()
                self.assertEqual(gateway.monthly_ike_usage(root, {"offline"}), {
                    "month": month, "accounts": [{"login": "offline", "upload": 7, "download": 13}],
                })
                self.assertEqual(path.read_bytes(), before)

    def test_inspection_reports_supported_release_and_keeps_other_targets_ineligible(self):
        releases = (
            ("ubuntu", "22.04", "ready"),
            ("ubuntu", "24.04", "ready"),
            ("ubuntu", "26.04", "ready"),
            ("ubuntu", "26.10", "unsupported"),
            ("debian", "22.04", "unsupported"),
        )
        for identity, version, state in releases:
            with self.subTest(identity=identity, version=version), \
                 patch.object(gateway.os, "geteuid", return_value=0), \
                 patch.object(gateway.platform, "system", return_value="Linux"), \
                 patch.object(gateway.platform, "machine", return_value="x86_64"), \
                 patch.object(Path, "read_text", return_value=f'ID={identity}\nVERSION_ID="{version}"\n'), \
                 patch.object(Path, "is_dir", return_value=True), \
                 patch.object(Path, "is_file", return_value=True), \
                 patch.object(gateway, "inspect", return_value={"state": "ready"}) as inspect:
                result = gateway.dispatch({"action": "inspect"})
                self.assertEqual(result["state"], state)
                if state == "ready":
                    self.assertEqual(result["os"], f"Ubuntu {version}")
                    inspect.assert_called_once_with(None)
                else:
                    self.assertNotIn("os", result)
                    inspect.assert_not_called()

    def test_only_exact_bundled_sources(self):
        for pins in (gateway.PINNED, gateway.GUEST_PINNED, gateway.LIFECYCLE_PINNED):
            exact = {name: base64.b64encode((WEB.parent / name).read_bytes()).decode() for name in pins}
            self.assertEqual(set(gateway.bundle(exact, pins)), set(pins))
        files = {name: base64.b64encode((WEB.parent / name).read_bytes()).decode() for name in gateway.PINNED}
        self.assertEqual(set(gateway.bundle(files)), set(gateway.PINNED))
        for bad in ({}, {**files, "../extra": "eA=="}, {**files, "gateway/scripts/install.sh": "eA=="}):
            with self.assertRaises(gateway.GuardError):
                gateway.bundle(bad)

    def test_reinstall_bundle_validates_the_complete_native_source(self):
        paths = {"reinstall/run.py", "reinstall/boot-pins.json", "reinstall/upstream.json"}
        manifest = json.loads((WEB.parent / "reinstall/upstream.json").read_text())
        paths.update("reinstall/vendor/" + name for name in manifest["files"])
        files = {name: base64.b64encode((WEB.parent / name).read_bytes()).decode() for name in paths}

        def archive(values):
            return base64.b64encode(gzip.compress(json.dumps(values).encode())).decode()

        self.assertEqual(set(gateway.reinstall_bundle(archive(files))), paths)
        for invalid in ({"reinstall/vendor/../append": "eA=="}, {"reinstall/run.py": "eA=="}):
            with self.assertRaises(gateway.GuardError):
                gateway.reinstall_bundle(archive({**files, **invalid}))

    def test_reinstall_return_requires_the_job_receipt_and_an_actual_ubuntu_version(self):
        job = "a" * 32
        good = {"job": job, "version": "24.04", "state": "complete", "message": "fixture"}
        request = {"action": "ubuntuVerify", "job": job, "ubuntu": "24.04", "address": "203.0.113.10"}

        @contextlib.contextmanager
        def receipt(*_args, **_options):
            yield io.BytesIO(json.dumps(good).encode())

        with patch.object(gateway, "valid_address", return_value=True), \
             patch.object(gateway, "eligible_version", return_value="24.04") as os_version, \
             patch.object(gateway, "require_secure_directory"), \
             patch.object(gateway, "owned_file", receipt), \
             patch.object(Path, "read_bytes", return_value=b"b" * 32):
            self.assertEqual(gateway.dispatch(request), {"state": "returned", "ubuntu": "24.04"})
            self.assertEqual(gateway.dispatch({**request, "job": "c" * 32}), {"state": "waiting"})
            self.assertEqual(gateway.dispatch({**request, "ubuntu": "26.04"}), {"state": "waiting"})
            os_version.return_value = None
            self.assertEqual(gateway.dispatch(request), {"state": "waiting"})

    def test_paired_reinstall_requires_the_exact_owned_manifest_role_endpoint_and_recipe(self):
        entry, exit_address = "192.0.2.17", "198.51.100.18"
        request = {"pair": "a" * 32, "role": "exit", "operation": "b" * 32, "address": exit_address}
        digest = json.loads((WEB / "src/lib/pair-recipe.json").read_text())["digest"]
        self.assertEqual(gateway.PAIR_RECIPE_DIGEST, digest)
        manifest = {"version": 2, "bundle": digest, "configured": True, "plan": {
            "pair": request["pair"], "role": "exit", "server": entry, "exit_host": exit_address,
            "engine": "native-v2", "entry_protocol": "awg", "exit_protocol": "awg",
            "vpn_port": 51820, "tunnel_port": 443, "client_pool": "10.66.0.0/24",
            "test_ip": "10.249.255.254", "entry_address": "10.253.0.2/30",
            "exit_address": "10.253.0.1/30", "route_table": 51831,
        }}
        raw = json.dumps(manifest).encode()

        @contextlib.contextmanager
        def owned(path, limit, private=False):
            self.assertEqual(path, gateway.PAIR_MANIFEST)
            self.assertEqual(limit, 65536)
            self.assertTrue(private)
            yield io.BytesIO(raw)

        with patch.object(gateway, "owned_file", owned), patch.object(gateway, "valid_address", lambda value: value in (entry, exit_address)):
            self.assertEqual(gateway.require_pair_for_reinstall(request), (hashlib.sha256(raw).hexdigest(), manifest["plan"]))
            for wrong in ({"role": "entry"}, {"address": entry}, {"pair": "c" * 32}, {"operation": "invalid"}):
                with self.subTest(wrong=wrong), self.assertRaises(gateway.GuardError):
                    gateway.require_pair_for_reinstall({**request, **wrong})
            for drift in ({"bundle": "d" * 64}, {"resetting": True}, {"configured": False},
                          {"plan": {**manifest["plan"], "entry_protocol": "openvpn"}}):
                raw = json.dumps({**manifest, **drift}).encode()
                with self.subTest(drift=drift), self.assertRaises(gateway.Conflict):
                    gateway.require_pair_for_reinstall(request)
            mixed_plan = {**manifest["plan"], "exit_protocol": "openvpn", "tunnel_port": 1194}
            raw = json.dumps({**manifest, "plan": mixed_plan}).encode()
            self.assertEqual(gateway.require_pair_for_reinstall(request), (hashlib.sha256(raw).hexdigest(), mixed_plan))
            for protocol, port in (("ikev2", 500), ("xray", 443)):
                topology = {**manifest["plan"], "exit_protocol": protocol, "tunnel_port": port}
                raw = json.dumps({**manifest, "plan": topology}).encode()
                self.assertEqual(gateway.require_pair_for_reinstall(request), (hashlib.sha256(raw).hexdigest(), topology))
            topology = {**manifest["plan"], "entry_protocol": "ikev2", "vpn_port": 500,
                        "exit_protocol": "trusttunnel", "tunnel_port": 443}
            raw = json.dumps({**manifest, "plan": topology}).encode()
            self.assertEqual(gateway.require_pair_for_reinstall(request), (hashlib.sha256(raw).hexdigest(), topology))
            for drift in ({"tunnel_port": 443}, {"access_mode": "password"}, {"exit_protocol": "ikev2"}):
                raw = json.dumps({**manifest, "plan": {**mixed_plan, **drift}}).encode()
                with self.subTest(drift=drift), self.assertRaises(gateway.Conflict):
                    gateway.require_pair_for_reinstall(request)

        with patch.object(gateway.os.path, "lexists", return_value=True), self.assertRaises(gateway.Conflict):
            gateway.require_single_for_reinstall()

    def test_pair_review_seals_manifest_and_only_recovers_the_original_native_plan(self):
        original = {"pair": "a" * 32, "role": "entry", "operation": "b" * 32,
                    "address": "192.0.2.17", "ubuntu": "24.04", "files": {}}
        filesystem = "f" * 64
        snapshot = "1" * 64
        scope = {"machine": "e" * 64, "disk_bytes": 40 * 1024**3, "boot": "BIOS"}
        durable = {"job": "c" * 32, "version": "24.04", "fingerprint": "SHA256:" + "A" * 43,
                   "scope": scope, "paired_operation": original["operation"], "token": "d" * 64,
                   "expires": time.time() + 86400}
        native = SimpleNamespace(
            plan=Mock(return_value=durable.copy()), atomic=Mock(), inspect=Mock(return_value=scope.copy()),
            scope_digest=lambda value: json.dumps(value, sort_keys=True), start=Mock(),
        )
        with patch.object(gateway, "bundle", return_value={}), \
             patch.object(gateway, "require_pair_for_reinstall", return_value=(filesystem, original)), \
             patch.object(gateway, "exclusive_pair_reinstall", contextlib.nullcontext), \
             patch.object(gateway.tempfile, "TemporaryDirectory", return_value=contextlib.nullcontext("/unused")), \
             patch.object(gateway, "load_reinstall", return_value=native), \
             patch.object(gateway, "require_current_pair_snapshot"), \
             patch.object(gateway, "private_reinstall_plan", return_value=durable):
            result = gateway.manage_pair_reinstall_review({**original, "action": "pairUbuntuReview", "snapshot": snapshot})
            native.plan.assert_called_once_with({"version": "24.04", "paired_operation": "b" * 32})
            native.atomic.assert_called_once_with(gateway.REINSTALL_STATE / "plan.json", {
                **durable, "pair_manifest": filesystem, "recovery_snapshot": snapshot,
            })
            self.assertEqual(result["machine"], scope["machine"])
            self.assertEqual(result["fingerprint"], durable["fingerprint"])
            native.plan.reset_mock()
            native.atomic.reset_mock()
            plan = {**original, "action": "pairUbuntuPlan", "job": result["job"], "fingerprint": result["fingerprint"]}
            self.assertEqual(gateway.manage_pair_reinstall_review(plan), {"token": durable["token"]})
            for mismatch in ({"job": "e" * 32}, {"operation": "e" * 32}, {"fingerprint": "SHA256:" + "B" * 43},
                             {"ubuntu": "26.04"}):
                with self.subTest(mismatch=mismatch), self.assertRaises(gateway.Conflict):
                    gateway.manage_pair_reinstall_review({**plan, **mismatch})
            native.inspect.return_value = {**scope, "boot": "EFI"}
            with self.assertRaises(gateway.Conflict):
                gateway.manage_pair_reinstall_review(plan)
            native.inspect.return_value = scope
            durable["pair_manifest"] = "e" * 64
            with self.assertRaises(gateway.Conflict):
                gateway.manage_pair_reinstall_review(plan)
            native.plan.assert_not_called()
            native.atomic.assert_not_called()
            native.start.assert_not_called()

    def test_pair_recipe_is_rehashed_in_the_installed_bundle_order_before_recovery_export(self):
        def owned(path, limit):
            content = path.read_bytes()
            self.assertLessEqual(len(content), limit)
            return content + (b"\n" if changed and path.name == "recovery.py" else b"")

        changed = False
        with patch.object(gateway, "PAIR_RELEASE", WEB.parent), \
             patch.object(gateway, "require_secure_directory"), \
             patch.object(gateway, "read_owned", side_effect=owned):
            gateway.verified_pair_recovery_recipe()
            changed = True
            with self.assertRaises(gateway.GuardError):
                gateway.verified_pair_recovery_recipe()

    def test_pair_recovery_digest_matches_shared_javascript_canonical_encoding(self):
        snapshot = {"schema": 2, "role": "exit", "created": 1.25,
                    "state": {"users": [{"login": "fixture", "created": 123, "enabled": True, "person": "Amélie 🌐"}]},
                    "filter_policy": {"level": "standard", "enabled": True}}
        # pairArchiveDigest(snapshot without its top-level created timestamp).
        expected = "6195008ce2d51ea7f39dd60600ea7bdac2be3fef9f9bbd440641cca598231806"
        self.assertEqual(gateway.recovery_snapshot_digest(snapshot), expected)
        self.assertEqual(gateway.recovery_snapshot_digest({**snapshot, "created": 2.5}), expected)
        snapshot["state"]["users"][0]["created"] += 1
        self.assertNotEqual(gateway.recovery_snapshot_digest(snapshot), expected)
        with self.assertRaises(gateway.GuardError):
            gateway.recovery_snapshot_digest({**snapshot, "ambiguous": 1.25})

    def test_pair_recovery_export_rejects_changed_accounts_filter_and_wrong_role(self):
        reviewed = {"pair": "a" * 32, "role": "exit", "entry_protocol": "awg", "exit_protocol": "openvpn",
                    "exit_host": "198.51.100.18", "tunnel_port": 1194}
        original = {"schema": 2, "adapter": "openvpn-identity-v1", "purpose": "rookstride-owner-recovery-node",
                    "deployment": "a" * 32, "role": "exit", "created": 1.25,
                    "state": {"protocol": "openvpn", "server": reviewed["exit_host"], "port": 1194,
                              "users": [{"login": "fixture", "enabled": True}]},
                    "plan": reviewed,
                    "filter_policy": {"level": "standard", "enabled": True}}
        digest = gateway.recovery_snapshot_digest(original)

        def reply(snapshot):
            return SimpleNamespace(returncode=0, stdout=json.dumps(snapshot).encode())

        with patch.object(gateway, "read_pair_manifest", return_value=(b"", {"bundle": gateway.PAIR_RECIPE_DIGEST})), \
             patch.object(gateway, "verified_pair_recovery_recipe") as verify, \
             patch.object(gateway.subprocess, "run", return_value=reply({**original, "created": 2.5})) as command:
            gateway.require_current_pair_snapshot(reviewed, digest)
            verify.assert_called_once_with(gateway.PAIR_RECIPE_DIGEST)
            self.assertEqual(command.call_args.args[0][-1], str(gateway.PAIR_RELEASE / "server"))
            for stale in ({"state": {**original["state"], "users": []}},
                          {"filter_policy": {"level": "standard", "enabled": False}}):
                command.return_value = reply({**original, **stale})
                with self.subTest(stale=stale), self.assertRaises(gateway.PairSnapshotChanged):
                    gateway.require_current_pair_snapshot(reviewed, digest)
            for invalid in ({"role": "entry"}, {"plan": {**reviewed, "tunnel_port": 443}},
                            {"state": {**original["state"], "server": "192.0.2.17"}},
                            {"state": {**original["state"], "port": 1194.0}},
                            {"state": {**original["state"], "access_mode": "password"}}):
                command.return_value = reply({**original, **invalid})
                with self.subTest(invalid=invalid), self.assertRaises(gateway.Conflict) as other:
                    gateway.require_current_pair_snapshot(reviewed, digest)
                self.assertIs(type(other.exception), gateway.Conflict)

            for protocol, port in (("ikev2", 500), ("xray", 443)):
                plan = {**reviewed, "exit_protocol": protocol, "tunnel_port": port}
                state = {**original["state"], "protocol": protocol, "port": port, "access_mode": "profile"}
                snapshot = {**original, "adapter": protocol + "-identity-v1", "state": state, "plan": plan}
                command.return_value = reply(snapshot)
                gateway.require_current_pair_snapshot(plan, gateway.recovery_snapshot_digest(snapshot))

    def test_native_result_distinguishes_a_snapshot_mismatch_from_other_conflicts(self):
        for conflict, reason in ((gateway.PairSnapshotChanged, "pair-snapshot-changed"), (gateway.Conflict, None)):
            output = io.StringIO()
            with self.subTest(conflict=conflict.__name__), \
                 patch.object(gateway.os, "umask"), patch.object(gateway.os, "environ", {}), \
                 patch.object(gateway.signal, "signal"), \
                 patch.object(gateway.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"{}\n"))), \
                 patch.object(gateway, "dispatch", side_effect=conflict("Fixture rejection.")), \
                 contextlib.redirect_stdout(output):
                gateway.main()
                expected = {"state": "conflict", "message": "Fixture rejection."}
                if reason:
                    expected["reason"] = reason
                self.assertEqual(json.loads(output.getvalue()), expected)

    def test_pair_snapshot_is_sealed_and_rechecked_under_the_same_locks_before_token_or_erase(self):
        scope = {"machine": "e" * 64, "disk_bytes": 40 * 1024**3, "boot": "BIOS"}
        manifest = "f" * 64
        snapshot = "1" * 64
        request = {"pair": "a" * 32, "role": "entry", "operation": "b" * 32,
                   "address": "192.0.2.17", "ubuntu": "24.04", "files": {}}
        plan = {"job": "c" * 32, "version": "24.04", "fingerprint": "SHA256:" + "A" * 43,
                "scope": scope, "paired_operation": request["operation"], "token": "d" * 64,
                "expires": time.time() + 86400}
        native = SimpleNamespace(plan=Mock(return_value=plan.copy()), atomic=Mock(), inspect=Mock(return_value=scope),
                                 CONFIRM="WIPE SERVER AND REINSTALL UBUNTU", scope_digest=lambda value: value, start=Mock())
        locked = False
        changed = False
        verified = []
        with self.assertRaisesRegex(gateway.GuardError, "Unknown action or fields"):
            gateway.dispatch({**request, "action": "pairUbuntuReview"})

        @contextlib.contextmanager
        def locked_pair():
            nonlocal locked
            self.assertFalse(locked)
            locked = True
            try:
                yield
            finally:
                locked = False

        def check_snapshot(call, sealed):
            self.assertTrue(locked)
            self.assertEqual(sealed, snapshot)
            self.assertEqual(call["role"], request["role"])
            verified.append(call["role"])
            if changed:
                raise gateway.Conflict("fixture snapshot changed")

        with patch.object(gateway, "bundle", return_value={}), patch.object(gateway, "reinstall_bundle", return_value={}), \
             patch.object(gateway, "require_pair_for_reinstall", return_value=(manifest, request)), \
             patch.object(gateway, "exclusive_pair_reinstall", locked_pair), patch.object(gateway, "require_secure_directory"), \
             patch.object(gateway.tempfile, "TemporaryDirectory", return_value=contextlib.nullcontext("/unused")), \
             patch.object(gateway, "load_reinstall", return_value=native), \
             patch.object(gateway, "private_reinstall_plan", return_value=plan), \
             patch.object(gateway, "require_current_pair_snapshot", side_effect=check_snapshot):
            gateway.manage_pair_reinstall_review({**request, "action": "pairUbuntuReview", "snapshot": snapshot})
            self.assertEqual(plan["recovery_snapshot"], snapshot)
            pending = {**request, "job": plan["job"], "fingerprint": plan["fingerprint"]}
            self.assertEqual(gateway.manage_pair_reinstall_review({**pending, "action": "pairUbuntuPlan"}), {"token": plan["token"]})
            apply = {**pending, "action": "pairUbuntuApply", "token": plan["token"],
                     "confirmation": native.CONFIRM, "password": "fixture only"}
            del plan["recovery_snapshot"]
            with self.assertRaises(gateway.Conflict):
                gateway.manage_pair_reinstall_review({**pending, "action": "pairUbuntuPlan"})
            with self.assertRaises(gateway.Conflict):
                gateway.apply_reinstall(apply)
            plan["recovery_snapshot"] = snapshot
            changed = True
            with self.assertRaises(gateway.Conflict):
                gateway.manage_pair_reinstall_review({**pending, "action": "pairUbuntuPlan"})
            with self.assertRaises(gateway.Conflict):
                gateway.apply_reinstall(apply)
            native.start.assert_not_called()
            self.assertEqual(verified, [request["role"]] * 4)

    def test_pair_apply_uses_reviewed_token_and_standalone_cannot_consume_paired_plan(self):
        req = {"action": "pairUbuntuApply", "files": "fixture", "job": "c" * 32,
               "fingerprint": "SHA256:" + "B" * 43, "token": "d" * 64,
               "confirmation": "WIPE SERVER AND REINSTALL UBUNTU", "password": "fixture only"}
        launched = {"job": req["job"], "version": "24.04", "fingerprint": req["fingerprint"], "state": "preparing"}
        plan = {"job": req["job"], "fingerprint": req["fingerprint"], "token": req["token"], "paired_operation": "b" * 32}
        native = SimpleNamespace(CONFIRM=req["confirmation"], start=Mock(return_value=launched))
        with patch.object(gateway, "reinstall_bundle", return_value={}), \
             patch.object(gateway, "require_pair_for_reinstall", return_value=("fixture", {})), \
             patch.object(gateway, "require_pair_reinstall_plan", return_value=plan), \
             patch.object(gateway, "exclusive_pair_reinstall", contextlib.nullcontext), \
             patch.object(gateway, "exclusive_install", contextlib.nullcontext), \
             patch.object(gateway, "require_secure_directory"), \
             patch.object(gateway, "require_single_for_reinstall"), \
             patch.object(gateway.tempfile, "TemporaryDirectory", return_value=contextlib.nullcontext("/unused")), \
             patch.object(gateway, "load_reinstall", return_value=native), \
             patch.object(gateway, "read_owned", return_value=json.dumps(plan).encode()):
            for wrong in ({"confirmation": "DELETE PAIR"}, {"token": "e" * 64}, {"action": "ubuntuApply"}):
                with self.subTest(wrong=wrong), self.assertRaises(gateway.GuardError):
                    gateway.apply_reinstall({**req, **wrong})
            native.start.assert_not_called()
            self.assertEqual(gateway.apply_reinstall(req), gateway.reinstall_status(launched))
            native.start.assert_called_once_with({
                "token": req["token"], "confirmation": req["confirmation"], "password": req["password"],
            })

    def test_only_ssh_and_known_os_sockets(self):
        ssh = 'tcp LISTEN 0 4 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=1),("systemd",pid=2,fd=1))'
        dns = 'udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:* users:(("systemd-resolve",pid=3,fd=2))'
        dhcp4 = 'udp UNCONN 0 0 0.0.0.0%eth0:68 0.0.0.0:* users:(("dhcpcd",pid=4,fd=3))'
        dhcp6 = 'udp UNCONN 0 0 [fe80::1]%eth0:546 [::]:* users:(("dhcpcd",pid=4,fd=4))'
        mdns = 'udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("systemd-resolve",pid=3,fd=5))'
        self.assertFalse(gateway.reserved_socket_or_application(ssh + "\n" + dns, "2222"))
        self.assertFalse(gateway.reserved_socket_or_application("\n".join((ssh, dns, dhcp4, dhcp6, mdns)), "2222"))
        for rows in ("", ssh.replace("sshd", "httpd"), dns, ssh + "\n" + dns.replace("127.0.0.53", "0.0.0.0"),
                     ssh + "\n" + dns.replace(":53 ", ":500 "), ssh + "\n" + "invalid",
                     ssh + "\n" + dhcp4.replace("dhcpcd", "other"), ssh + "\n" + dhcp6.replace(":546 ", ":500 "),
                     ssh + "\n" + dhcp4.replace("udp", "tcp", 1),
                     ssh + "\n" + mdns.replace("systemd-resolve", "other"),
                     ssh + "\n" + mdns.replace("udp", "tcp", 1)):
            self.assertTrue(gateway.reserved_socket_or_application(rows, "2222"))

    def test_route_collisions(self):
        self.assertFalse(gateway.conflicting_route([{"dst":"default"}, {"dst":"172.31.0.0/20"}]))
        for dst in ("10.252.0.44", "10.254.0.1", "10.0.0.0/8", "fd42:252::1"):
            self.assertTrue(gateway.conflicting_route([{"dst": dst}]))

    def test_only_the_exact_ssh_only_fail2ban_table_may_be_preserved(self):
        table = {"family": "inet", "table": "f2b-table"}
        fixture = [
            {"table": {"family": "inet", "name": "f2b-table", "handle": 5}},
            {"set": {**table, "name": "addr-set-sshd", "type": "ipv4_addr", "elem": ["192.0.2.15"]}},
            {"chain": {**table, "name": "f2b-chain", "type": "filter", "hook": "input", "prio": -1, "policy": "accept"}},
            {"rule": {**table, "chain": "f2b-chain", "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@addr-set-sshd"}},
                {"reject": {"type": "icmp", "expr": "port-unreachable"}},
            ]}},
        ]
        self.assertTrue(gateway.only_ssh_ban(fixture, "22"))
        self.assertFalse(gateway.only_ssh_ban(fixture, "2222"))
        self.assertFalse(gateway.only_ssh_ban(fixture + [fixture[0]], "22"))
        self.assertFalse(gateway.only_ssh_ban(fixture[:-1], "22"))
        for index, kind, field, value in (
            (1, "set", "elem", ["192.0.2.0/24"]),
            (2, "chain", "hook", "forward"),
            (2, "chain", "policy", "drop"),
            (3, "rule", "expr", [{"accept": None}]),
        ):
            with self.subTest(field=field):
                changed = deepcopy(fixture)
                changed[index][kind][field] = value
                self.assertFalse(gateway.only_ssh_ban(changed, "22"))

    def test_pair_preflight_covers_planned_routes_and_abbreviates_identity(self):
        self.assertTrue(gateway.conflicting_route([{"dst":"10.66.0.17"}], gateway.PAIR_NETWORKS))
        self.assertTrue(gateway.conflicting_route([{"dst":"10.253.0.2"}], gateway.PAIR_NETWORKS))
        machine = b"a" * 32
        with patch.object(gateway, "read_owned", return_value=machine + b"\n"), \
             patch.object(gateway, "guarded_fresh", return_value=True) as fresh:
            self.assertEqual(gateway.inspect_pair_node(), {"state":"ready", "machine":gateway.hashlib.sha256(machine).hexdigest()})
            fresh.assert_called_once_with(gateway.POOL_NETWORKS + gateway.PAIR_NETWORKS)

    def test_existing_dangling_link_refuses_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "configuration"
            path.symlink_to(Path(tmp) / "absent")
            with patch.object(gateway, "CONFLICTS", (str(path),)):
                self.assertTrue(gateway.has_conflicting_files())

    def test_unstarted_ubuntu_review_leaves_fresh_single_vpn_available(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as patches:
            state = Path(tmp) / "rookstride-reinstall"
            state.mkdir(mode=0o700)
            planned = state / ("planned-" + "a" * 32)
            planned.mkdir(mode=0o700)
            for name in ("ssh_host_ecdsa_key", "ssh_host_ecdsa_key.pub"):
                (planned / name).write_text("synthetic key fixture")
            plan = state / "plan.json"
            details = {"version": "24.04", "job": "a" * 32, "token": "b" * 64,
                       "fingerprint": "SHA256:" + "c" * 43, "scope": {}, "expires": 1000}
            plan.write_text(json.dumps(details))
            patches.enter_context(patch.object(gateway, "REINSTALL_STATE", state))
            patches.enter_context(patch.object(gateway, "CONFLICTS", (str(state.parent / "rookstride*"),)))
            patches.enter_context(patch.object(gateway, "require_secure_directory"))
            patches.enter_context(patch.object(gateway, "owned_file", side_effect=lambda path, *args, **kwargs: path.open("rb")))

            self.assertTrue(gateway.has_conflicting_files())
            self.assertFalse(gateway.has_conflicting_files(allow_reinstall_review=True))
            for unexpected in ("current.json", "foreign-data", "a" * 32):
                marker = state / unexpected
                marker.touch()
                self.assertTrue(gateway.has_conflicting_files(allow_reinstall_review=True))
                gateway.invalidate_unstarted_reinstall_review()
                self.assertTrue(plan.exists())
                marker.unlink()
            plan.write_text(json.dumps({**details, "paired_operation": "d" * 32}))
            self.assertTrue(gateway.has_conflicting_files(allow_reinstall_review=True))
            plan.write_text(json.dumps(details))
            state.chmod(0o755)
            self.assertTrue(gateway.has_conflicting_files(allow_reinstall_review=True))
            state.chmod(0o700)

            owner = state.parent / "web-gateway"
            patches.enter_context(patch.object(gateway, "OWNER", owner))
            patches.enter_context(patch.object(gateway, "SINGLE_STATE", state.parent / "single"))
            patches.enter_context(patch.object(gateway, "inspect", return_value={"state": "ready"}))
            patches.enter_context(patch.dict(sys.modules, routes=SimpleNamespace(PROTOCOLS=())))
            patches.enter_context(patch.dict(gateway.os.environ, SSH_CONNECTION="192.0.2.2 1024 203.0.113.20 22"))

            def start_protocol(request):
                if request["action"] == "plan":
                    return {"port": 51820}
                self.assertFalse(plan.exists())
                return {"job": "d" * 32, "bundle": "e" * 64, "install_context": {"instance": "f" * 32}}

            single = SimpleNamespace(model=SimpleNamespace(PROTOCOLS=["awg"]),
                                     action=Mock(side_effect=start_protocol))
            address = "203.0.113.20"
            request = {"method": "awg"}
            self.assertEqual(gateway.single_action(single, request, "protocolReview", address, "admin"), {"port": 51820})
            self.assertTrue(plan.exists())
            result = gateway.single_action(single, {**request, "port": 51820}, "protocolApply", address, "admin")
            self.assertEqual(result["job"], "d" * 32)
            self.assertFalse(plan.exists())
            self.assertTrue(planned.is_dir())
            self.assertFalse(gateway.has_conflicting_files(allow_reinstall_review=True))

    def test_refuses_unknown_actions_private_targets_and_extra_inputs(self):
        for req in ({"action": "run"}, {"action": "inspect", "files": {}},
                    {"action": "profile", "address": "127.0.0.1"},
                    {"action": "profile", "address": "169.254.169.254"}, {"action": "profile", "address": "239.0.0.1"}):
            with self.assertRaises(gateway.GuardError):
                gateway.dispatch(req)

    def test_partial_or_changed_owner_never_triggers_fresh_preflight(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(gateway, "OWNER", Path(tmp)), patch.object(gateway, "guarded_fresh") as fresh:
                self.assertEqual(gateway.inspect(None)["state"], "occupied")
                fresh.assert_not_called()

    def test_profile_only_uses_public_certificate_and_recorded_identity(self):
        managed = {"uuid": "fixed", "login": "visitor"}
        profile = gateway.client_profile("203.0.113.1", "visitor", managed, b"test public CA")["profile"]
        self.assertEqual(profile["local"], {"eap_id":"visitor"})
        self.assertEqual(base64.b64decode(profile["remote"]["cert"]), b"test public CA")
        self.assertNotIn("password", json.dumps(profile).lower())

    def test_missing_cert_or_inactive_service_cannot_recover_a_profile(self):
        marker = {"format":1, "address":"203.0.113.1", "uuid":"20000000-0000-0000-0000-000000000001",
                  "login":"first", "caDigest":gateway.hashlib.sha256(b"ca").hexdigest(),
                  "configDigest":gateway.hashlib.sha256(b"conf").hexdigest()}
        with patch.object(gateway, "valid_address", return_value=True), \
             patch.object(gateway, "read_owned", side_effect=[json.dumps(marker).encode(), b"conf"]), \
             patch.object(gateway, "ca_der", return_value=b"ca"), patch.object(gateway, "healthy_units", return_value=False):
            with self.assertRaises(gateway.GuardError):
                gateway.verified_instance("203.0.113.1")
        with patch.object(gateway, "valid_address", return_value=True), \
             patch.object(gateway, "read_owned", return_value=json.dumps(marker).encode()), \
             patch.object(gateway, "ca_der", return_value=b"different CA"):
            with self.assertRaises(gateway.GuardError):
                gateway.verified_instance("203.0.113.1")

    def test_staged_install_success_and_partial_failure_without_process_execution(self):
        original_temp = tempfile.TemporaryDirectory
        files = {name:base64.b64encode((WEB.parent / name).read_bytes()).decode() for name in gateway.PINNED}
        req = {"address":"203.0.113.1", "login":"owner", "vpnPassword":"fixture value", "files":files}
        for installer_code, verifier_code, session_control in ((0, 0, True), (1, 0, True), (0, 1, True), (0, 0, False)):
            with self.subTest(install=installer_code, verify=verifier_code, session_control=session_control), original_temp() as scratch, contextlib.ExitStack() as stack:
                root = Path(scratch)
                temporary_paths = []
                def local_workspace(prefix, dir):
                    self.assertEqual(dir, "/run")
                    return original_temp(prefix=prefix, dir=root)
                def fake_process(args, **kwargs):
                    file = Path(args[1])
                    work = file.parents[2]
                    temporary_paths.append(work)
                    self.assertEqual(args[0], "/bin/bash")
                    self.assertEqual(kwargs["cwd"], "/")
                    self.assertEqual(kwargs["stdout"], gateway.subprocess.DEVNULL)
                    self.assertEqual(kwargs["stderr"], gateway.subprocess.DEVNULL)
                    env = kwargs["env"]
                    self.assertNotIn("fixture value", str(env))
                    if file.name == "install.sh":
                        self.assertEqual(env["ROOKSTRIDE_VERIFY_SEPARATELY"], "YES")
                        self.assertEqual(env["ROOKSTRIDE_REQUIRE_SESSION_CONTROL"], "YES")
                        secret = Path(env["VPN_PASSWORD_FILE"])
                        self.assertEqual(secret.stat().st_mode & 0o777, 0o600)
                        self.assertEqual(secret.read_text(), "fixture value\n")
                        return Mock(wait=Mock(return_value=installer_code))
                    self.assertEqual(file, work / "gateway/scripts/verify.sh")
                    self.assertEqual(env, gateway.SAFE_ENV)
                    self.assertFalse((work / "initial.password").exists())
                    return Mock(wait=Mock(return_value=verifier_code))
                stack.enter_context(patch.object(gateway, "OWNER", root / "owner"))
                stack.enter_context(patch.object(gateway, "exclusive_install", contextlib.nullcontext))
                stack.enter_context(patch.object(gateway, "inspect", return_value={"state":"ready"}))
                invalidate_review = stack.enter_context(patch.object(gateway, "invalidate_unstarted_reinstall_review"))
                stack.enter_context(patch.object(gateway.tempfile, "TemporaryDirectory", local_workspace))
                stack.enter_context(patch.object(gateway.subprocess, "Popen", fake_process))
                stack.enter_context(patch.object(gateway, "ca_der", return_value=b"test public certificate"))
                stack.enter_context(patch.object(gateway, "read_owned", return_value=b"test gateway configuration"))
                stack.enter_context(patch.object(gateway, "healthy_units", return_value=True))
                stack.enter_context(patch.object(gateway, "session_control_ready", return_value=session_control))
                if installer_code or verifier_code or not session_control:
                    with self.assertRaises(gateway.RecipeFailure) as failure:
                        gateway.install(req)
                    self.assertEqual(str(failure.exception), "installation" if installer_code else "verification")
                    self.assertTrue(gateway.OWNER.is_dir())
                    self.assertFalse((gateway.OWNER / "verified.json").exists())
                else:
                    self.assertEqual(gateway.install(req)["state"], "installed")
                    record = (gateway.OWNER / "verified.json").read_text()
                    self.assertEqual(json.loads(record)["login"], "owner")
                    self.assertNotIn("fixture value", record)
                self.assertEqual(len(temporary_paths), 1 if installer_code else 2)
                self.assertFalse(temporary_paths[0].exists())
                invalidate_review.assert_called_once_with()


class RouteRuntime(unittest.TestCase):
    def fixture(self):
        files = {"rook-routes": b"worker stub", "libcronet.so": b"library stub"}
        asset = {}
        body = io.BytesIO()
        with gateway.tarfile.open(fileobj=body, mode="w:gz") as archive:
            for name, (size, digest) in gateway.RUNTIME_FILES.items():
                raw = files[name]
                member = gateway.tarfile.TarInfo(name)
                member.size = asset[size] = len(raw)
                asset[digest] = gateway.hashlib.sha256(raw).hexdigest()
                archive.addfile(member, io.BytesIO(raw))
        payload = body.getvalue()
        asset.update(archive_bytes=len(payload), archive_sha256=gateway.hashlib.sha256(payload).hexdigest())
        return payload, asset, files

    def test_archive_and_both_components_must_match_before_publish(self):
        payload, asset, files = self.fixture()
        with tempfile.TemporaryDirectory() as tmp, patch.object(gateway, "require_secure_directory"), \
             patch.object(gateway, "owned_file", side_effect=lambda path, _limit: path.open("rb")):
            root = Path(tmp) / "runtime"
            for body, pins in ((payload[:-1], asset), (payload + b"more", asset),
                               (b"!" + payload[1:], asset), (payload, {**asset, "library_sha256": "0" * 64})):
                with self.subTest(size=len(body), pins=pins["library_sha256"]), self.assertRaises(gateway.GuardError):
                    gateway.install_route_runtime(root, pins, io.BytesIO(body))
                self.assertFalse(root.exists())
                self.assertEqual(list(Path(tmp).iterdir()), [])

            gateway.install_route_runtime(root, asset, io.BytesIO(payload))
            target = root / asset["sha256"]
            self.assertEqual({path.name: path.read_bytes() for path in target.iterdir()}, files)
            self.assertEqual({path.stat().st_mode & 0o777 for path in target.iterdir()}, {0o700})
            self.assertTrue(gateway.runtime_ready(root, asset))
            gateway.install_route_runtime(root, asset, io.BytesIO(payload))
            self.assertEqual(list(Path(tmp).iterdir()), [root])

            (target / "rook-routes").write_bytes(b"changed")
            with self.assertRaises(gateway.GuardError):
                gateway.install_route_runtime(root, asset, io.BytesIO(payload))
            self.assertEqual((target / "rook-routes").read_bytes(), b"changed")

    def test_review_is_read_only_and_apply_keeps_the_existing_server_guard(self):
        _, asset, _ = self.fixture()
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            pins = folder / "pins.json"
            pins.write_text(json.dumps({"assets": {"x86_64": asset}}))
            routes = SimpleNamespace(PROTOCOLS=("hysteria2",), PINS=pins, WORKER=folder / "runtime")
            simple = SimpleNamespace(model=SimpleNamespace(PROTOCOLS=("hysteria2",)),
                                     action=Mock(return_value={"port": 4455}))
            request = {"method": "hysteria2", "port": 4455, "runtimeArchitecture": "x86_64"}
            stream = io.BytesIO(b"fixture")
            with patch.dict(sys.modules, routes=routes), \
                 patch.dict(gateway.os.environ, SSH_CONNECTION="203.0.113.1 1 203.0.113.2 22"), \
                 patch.object(gateway.platform, "machine", return_value="x86_64"), \
                 patch.object(gateway, "OWNER", folder / "owner"), patch.object(gateway, "SINGLE_STATE", folder / "single"), \
                 patch.object(gateway, "install_route_runtime", side_effect=gateway.GuardError("fixture")) as upload, \
                 patch.object(gateway, "inspect", return_value={"state": "ready"}) as inspect:
                review = gateway.single_action(simple, {"method": "hysteria2"}, "protocolReview", "203.0.113.2", "owner")
                self.assertEqual(review, {"port": 4455, "runtimeArchitecture": "x86_64"})
                upload.assert_not_called()
                inspect.return_value = {"state": "occupied"}
                with self.assertRaises(gateway.Conflict):
                    gateway.single_action(simple, request, "protocolApply", "203.0.113.2", "owner", stream)
                upload.assert_not_called()
                inspect.return_value = {"state": "ready"}
                result = gateway.single_action(simple, request, "protocolApply", "203.0.113.2", "owner", stream)
                self.assertEqual(result, {"state": "runtimeUnavailable"})
                upload.assert_called_once_with(routes.WORKER, asset, stream)
                self.assertFalse(gateway.OWNER.exists())
                self.assertEqual([call.args[0]["action"] for call in simple.action.call_args_list], ["plan", "plan"])

    def test_secure_empty_single_state_after_pair_removal_allows_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            state = folder / "single"
            state.mkdir(mode=0o700)
            simple = SimpleNamespace(model=SimpleNamespace(PROTOCOLS=("xray",)),
                                     action=Mock(return_value={"port": 443}))
            with patch.dict(sys.modules, routes=SimpleNamespace(PROTOCOLS=())), \
                 patch.dict(gateway.os.environ, SSH_CONNECTION="203.0.113.1 1 203.0.113.2 22"), \
                 patch.object(gateway, "OWNER", folder / "owner"), patch.object(gateway, "SINGLE_STATE", state), \
                 patch.object(gateway, "require_secure_directory") as check_directory, \
                 patch.object(gateway, "inspect", return_value={"state": "removed"}):
                request = {"method": "xray"}
                self.assertEqual(gateway.single_action(simple, request, "protocolReview", "203.0.113.2", "owner"),
                                 {"port": 443})
                check_directory.assert_called_once_with(state)
                (state / "unrecognised").touch()
                with self.assertRaises(gateway.Conflict):
                    gateway.single_action(simple, request, "protocolReview", "203.0.113.2", "owner")
                self.assertEqual(simple.action.call_count, 1)


class ProviderSshIpSetPreflight(unittest.TestCase):
    ipv4 = """# Generated by iptables-save v1.8.10 (nf_tables)
*filter
:INPUT ACCEPT [3:192]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -p tcp -m multiport --dports 22 -m set --match-set f2b-sshd src -j REJECT --reject-with icmp-port-unreachable
COMMIT
# Completed by iptables-save
"""

    def setUp(self):
        table = {"family": "ip", "table": "filter"}
        self.nft = [
            {"table": {"family": "ip", "name": "filter", "handle": 1}},
            {"chain": {**table, "name": "INPUT", "handle": 2, "type": "filter",
                       "hook": "input", "prio": 0, "policy": "accept"}},
            {"rule": {**table, "chain": "INPUT", "handle": 3, "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "protocol"}}, "right": "tcp"}},
                {"xt": {"type": "match", "name": "multiport"}},
                {"xt": {"type": "match", "name": "set"}},
                {"counter": {"packets": 2, "bytes": 88}},
                {"xt": {"type": "target", "name": "REJECT"}},
            ]}},
        ]

    def test_accepts_the_ssh_only_rule_in_both_firewall_views(self):
        self.assertTrue(gateway.only_iptables_ssh_ban(self.ipv4, "", self.nft, "22"))
        self.nft[2]["rule"]["handle"] = 17
        self.nft[2]["rule"]["expr"][3]["counter"] = {"packets": 20, "bytes": 880}
        alternate_port = self.ipv4.replace("--dports 22", "--dports 2222").replace("[3:192]", "[10:640]")
        self.assertTrue(gateway.only_iptables_ssh_ban(alternate_port, "", self.nft, "2222"))

    def test_fresh_preflight_requires_single_mode_and_verified_ipset(self):
        outputs = {
            "systemctl": "", "ss": 'tcp LISTEN 0 4 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
            "ip": "[]", "iptables-save": self.ipv4, "ip6tables-save": "",
            "nft": json.dumps({"nftables": [{"metainfo": {"json_schema_version": 1}}, *self.nft]}),
        }
        with contextlib.ExitStack() as ctx:
            ctx.enter_context(patch.object(gateway, "require_secure_directory"))
            ctx.enter_context(patch.object(gateway, "has_conflicting_files", return_value=False))
            ctx.enter_context(patch.object(gateway.os.path, "lexists", return_value=False))
            ctx.enter_context(patch.dict(gateway.os.environ, SSH_CONNECTION="192.0.2.1 1024 203.0.113.2 22"))
            ctx.enter_context(patch.object(gateway.shutil, "which", side_effect=lambda name, path: name))
            ctx.enter_context(patch.object(gateway, "run", side_effect=lambda args: outputs[Path(args[0]).name]))
            ctx.enter_context(patch.object(gateway.subprocess, "run", return_value=SimpleNamespace(returncode=2)))
            ipset = ctx.enter_context(patch.object(gateway, "provider_ssh_ipset", return_value=True))
            self.assertFalse(gateway.guarded_fresh(gateway.POOL_NETWORKS + gateway.PAIR_NETWORKS))
            ipset.assert_not_called()
            self.assertTrue(gateway.guarded_fresh(allow_ssh_ban=True))
            ipset.assert_called_once_with()
            ipset.return_value = False
            self.assertFalse(gateway.guarded_fresh(allow_ssh_ban=True))

    def test_rejects_iptables_policy_outside_the_ssh_jail(self):
        for old, new in (
            (":INPUT ACCEPT", ":INPUT DROP"),
            (":FORWARD ACCEPT", ":FORWARD DROP"),
            (":OUTPUT ACCEPT", ":OUTPUT DROP"),
            ("-A INPUT", ":f2b-other - [0:0]\n-A INPUT"),
            ("COMMIT", "-A INPUT -j ACCEPT\nCOMMIT"),
            ("--dports 22", "--dports 22,443"),
            ("-p tcp", "-p udp"),
            ("f2b-sshd src", "f2b-sshd dst"),
            ("f2b-sshd src", "f2b-other src"),
            ("-m set", "! -m set"),
            ("-j REJECT", "-j ACCEPT"),
            ("icmp-port-unreachable", "tcp-reset"),
            ("COMMIT", "COMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT"),
        ):
            with self.subTest(change=new):
                self.assertFalse(gateway.only_iptables_ssh_ban(self.ipv4.replace(old, new), "", self.nft, "22"))
        self.assertFalse(gateway.only_iptables_ssh_ban(self.ipv4, self.ipv4, self.nft, "22"))
        self.assertFalse(gateway.only_iptables_ssh_ban(self.ipv4, "", self.nft, "2222"))
        for port in ("53", "3000"):
            with self.subTest(port=port):
                rule = self.ipv4.replace("--dports 22", "--dports " + port)
                self.assertFalse(gateway.only_iptables_ssh_ban(rule, "", self.nft, port))

    def test_rejects_extra_or_unverified_nftables_policy(self):
        hidden_rule = {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "expr": [{"accept": None}]}}
        for rows in ([], self.nft[:-1], self.nft + [hidden_rule],
                     self.nft + [{"table": {"family": "ip6", "name": "filter"}}],
                     [*self.nft[:2], None], [*self.nft[:2], {"rule": []}]):
            with self.subTest(rows=rows):
                self.assertFalse(gateway.only_iptables_ssh_ban(self.ipv4, "", rows, "22"))
        for index, kind, field, value in (
            (0, "table", "family", "inet"),
            (1, "chain", "policy", "drop"),
            (1, "chain", "hook", "forward"),
            (1, "chain", "prio", -1),
            (2, "rule", "chain", "OUTPUT"),
            (2, "rule", "expr", []),
        ):
            with self.subTest(field=field, value=value):
                changed = deepcopy(self.nft)
                changed[index][kind][field] = value
                self.assertFalse(gateway.only_iptables_ssh_ban(self.ipv4, "", changed, "22"))
        for index, expression in (
            (0, {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "protocol"}}, "right": "udp"}}),
            (1, {"xt": {"type": "match", "name": "comment"}}),
            (2, {"xt": {"type": "target", "name": "set"}}),
            (3, {"counter": {"name": "other"}}),
            (4, {"xt": {"type": "target", "name": "ACCEPT"}}),
        ):
            with self.subTest(expression=expression):
                changed = deepcopy(self.nft)
                changed[2]["rule"]["expr"][index] = expression
                self.assertFalse(gateway.only_iptables_ssh_ban(self.ipv4, "", changed, "22"))

    def test_requires_one_ipv4_ipset_and_no_parallel_legacy_tables(self):
        metadata = ("Name: f2b-sshd\nType: hash:ip\nRevision: 6\n"
                    "Header: family inet hashsize 1024 maxelem 65536 timeout 600 bucketsize 12 initval 0x12345678\n"
                    "Size in memory: 288\nReferences: 1\nNumber of entries: 1\n")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("iptables-save", "ip6tables-save"):
                (root / name).symlink_to(root / "xtables-nft-multi")
            (root / "xtables-nft-multi").touch()

            def target_path(path):
                return root / Path(path).name if str(path).startswith("/proc/net/") else Path(path)

            def executable(name, path):
                return str(root / name)

            with patch.object(gateway, "Path", side_effect=target_path), patch.object(gateway.shutil, "which", executable):
                for names, details, expected in (
                    ("f2b-sshd\n", metadata, True),
                    ("f2b-sshd\nother\n", metadata, False),
                    ("f2b-other\n", metadata, False),
                    ("f2b-sshd\n", metadata.replace("Name: f2b-sshd", "Name: other"), False),
                    ("f2b-sshd\n", metadata.replace("hash:ip", "hash:net"), False),
                    ("f2b-sshd\n", metadata.replace("family inet ", "family inet6 "), False),
                    ("f2b-sshd\n", metadata.replace("hashsize 1024", "hashsize 0"), False),
                    ("f2b-sshd\n", metadata.replace("maxelem 65536", "maxelem 0"), False),
                    ("f2b-sshd\n", metadata.replace("timeout 600", "timeout -1"), False),
                    ("f2b-sshd\n", metadata.replace("0x12345678", "0xnothex"), False),
                    ("f2b-sshd\n", metadata.replace("family inet ", "family inet netmask 8 "), False),
                    ("f2b-sshd\n", metadata.replace("0x12345678", "0x12345678 bitmask 255.255.0.0"), False),
                    ("f2b-sshd\n", metadata.replace("References: 1", "References: 2"), False),
                ):
                    with self.subTest(sets=names, details=details), patch.object(gateway, "run", side_effect=[names, details]):
                        self.assertEqual(gateway.provider_ssh_ipset(), expected)
                with patch.object(gateway, "run") as commands:
                    for name in ("ip_tables_names", "ip6_tables_names"):
                        with self.subTest(legacy=name):
                            legacy = root / name
                            legacy.write_text("filter\n")
                            self.assertFalse(gateway.provider_ssh_ipset())
                            legacy.unlink()
                    (root / "ip6tables-save").unlink()
                    (root / "ip6tables-save").symlink_to(root / "xtables-legacy-multi")
                    self.assertFalse(gateway.provider_ssh_ipset())
                    commands.assert_not_called()


class ProviderDockerPreflight(unittest.TestCase):
    def test_firewall_signature_ignores_counters_and_covers_packet_policy(self):
        iptables = "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -j DOCKER-USER\nCOMMIT\n"
        nft = [{"rule": {"family": "ip", "table": "filter", "chain": "FORWARD", "handle": 3,
                         "expr": [{"counter": {"packets": 4, "bytes": 32}}, {"drop": None}]}}]
        expected = gateway.docker_firewall_signature(iptables, "", nft)
        nft[0]["rule"]["handle"] = 38
        nft[0]["rule"]["expr"][0]["counter"]["packets"] = 99
        self.assertEqual(gateway.docker_firewall_signature(iptables.replace("[0:0]", "[1:8]"), "", nft), expected)
        self.assertNotEqual(gateway.docker_firewall_signature(iptables.replace("DROP", "ACCEPT"), "", nft), expected)
        nft[0]["rule"]["expr"][1] = {"accept": None}
        self.assertNotEqual(gateway.docker_firewall_signature(iptables, "", nft), expected)

    def test_docker_baseline_requires_empty_inventory_and_only_default_networks(self):
        info = "0 0 /var/lib/docker inactive"
        networks = "none null\nbridge bridge\nhost host\n"
        for facts, volumes, links, expected in (
            (info, "", networks, True),
            ("1 0 /var/lib/docker inactive", "", networks, False),
            (info, "stored-data\n", networks, False),
            (info, "", networks + "site bridge\n", False),
        ):
            with self.subTest(expected=expected, facts=facts, volumes=volumes, links=links), \
                 patch.object(gateway, "require_secure_directory"), \
                 patch.object(gateway, "run", side_effect=[facts, volumes, links]):
                self.assertEqual(gateway.idle_docker_image(), expected)


class NativeProtocolInventory(unittest.TestCase):
    def test_only_verified_docker_sibling_can_retain_containerd_loopback(self):
        ssh = 'tcp LISTEN 0 128 *:22 *:* users:(("sshd",pid=1,fd=3))'
        base = 'tcp LISTEN 0 128 127.0.0.1:36842 *:* users:(("containerd",pid=24,fd=7))'
        docker = {("udp", "51820"): {"docker-proxy"}}
        with patch.object(gateway, "containerd_loopback", return_value=True) as verify:
            self.assertFalse(gateway.reserved_socket_or_application(ssh+"\n"+base, "22", (), docker))
            verify.assert_called_once_with("36842", 'users:(("containerd",pid=24,fd=7))')
            verify.reset_mock()
            for row, siblings in ((base, None), (base, {("tcp", "443"): {"xray"}}),
                                  (base.replace("127.0.0.1", "0.0.0.0"), docker),
                                  (base.replace("tcp", "udp"), docker), (base.replace("36842", "53"), docker),
                                  (base.replace("containerd", "other"), docker)):
                with self.subTest(row=row, siblings=siblings):
                    self.assertTrue(gateway.reserved_socket_or_application(ssh+"\n"+row, "22", (), siblings))
            verify.assert_not_called()
            verify.return_value = False
            self.assertTrue(gateway.reserved_socket_or_application(ssh+"\n"+base, "22", (), docker))

    def test_containerd_socket_belongs_to_service_executable_in_ephemeral_range(self):
        owners = 'users:(("containerd",pid=24,fd=7))'
        with patch.object(Path, "read_text", return_value="32768 60999"), \
             patch.object(gateway, "run", return_value="24\n") as unit, \
             patch.object(Path, "lstat", return_value=SimpleNamespace(st_uid=0, st_mode=0o100755)) as executable, \
             patch.object(Path, "samefile", return_value=True) as same:
            self.assertTrue(gateway.containerd_loopback("36842", owners))
            unit.assert_called_once_with(["/usr/bin/systemctl", "show", "--value", "--property=MainPID", "containerd.service"])
            same.assert_called_once_with(Path("/proc/24/exe"))
            self.assertFalse(gateway.containerd_loopback("3001", owners))
            self.assertFalse(gateway.containerd_loopback("62000", owners))
            self.assertFalse(gateway.containerd_loopback("36842", owners.replace("pid=24", "pid=25")))
            self.assertFalse(gateway.containerd_loopback("36842", owners+owners))
            same.return_value = False
            self.assertFalse(gateway.containerd_loopback("36842", owners))
            same.return_value = True
            executable.return_value = SimpleNamespace(st_uid=1000, st_mode=0o100755)
            self.assertFalse(gateway.containerd_loopback("36842", owners))

    def test_managed_native_listener_does_not_waive_ike_port_conflicts(self):
        rows = [
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
            'tcp LISTEN 0 128 *:443 *:* users:(("xray",pid=2,fd=4))',
            'udp UNCONN 0 0 10.253.0.1:5354 0.0.0.0:* users:(("AdGuardHome",pid=3,fd=5))',
        ]
        listeners = {("tcp", "443"): {"xray"}, ("udp", "4500"): {"docker-proxy"}}
        dns = {("udp", "10.253.0.1", "5354")}
        self.assertFalse(gateway.reserved_socket_or_application("\n".join(rows), "22", dns, listeners))
        self.assertTrue(gateway.reserved_socket_or_application("\n".join(rows).replace('"xray"', '"foreign"'), "22", dns, listeners))
        busy = 'udp UNCONN 0 0 0.0.0.0:4500 0.0.0.0:* users:(("docker-proxy",pid=4,fd=6))'
        self.assertTrue(gateway.reserved_socket_or_application("\n".join([*rows, busy]), "22", dns, listeners))

    def test_trusttunnel_endpoint_can_keep_its_loopback_forwarder(self):
        rows = [
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
            'tcp LISTEN 0 128 *:443 *:* users:(("trusttunnel_end",pid=2,fd=4))',
            'tcp LISTEN 0 128 127.0.0.1:32001 *:* users:(("rook-routes",pid=3,fd=5))',
        ]
        listeners = {("tcp", "443"): {"trusttunnel_end", "trusttunnel_endpoint"}}
        self.assertFalse(gateway.reserved_socket_or_application("\n".join(rows), "22", (), listeners))
        public = "\n".join(rows).replace("127.0.0.1:32001", "*:32001")
        self.assertTrue(gateway.reserved_socket_or_application(public, "22", (), listeners))

    def test_inventory_selects_ike_or_native_only_with_verified_ownership(self):
        with patch.object(gateway, "protocol_inventory", return_value={"awg": (None, {})}), \
             patch.object(gateway, "native_status", return_value={"state": "protocolInstalled", "method": "awg"}), \
             patch.object(gateway, "ike_report", return_value={"state": "installed", "method": "ikev2"}) as ike:
            mixed = ["awg", "ikev2"]
            self.assertEqual(gateway.protocol_status("192.0.2.8")["installedMethods"], mixed)
            self.assertEqual(gateway.protocol_status("192.0.2.8", "ikev2"),
                             {"state": "installed", "method": "ikev2", "installedMethods": mixed})
            ike.return_value = None
            with self.assertRaises(gateway.Conflict):
                gateway.protocol_status("192.0.2.8", "ikev2")

    def test_addition_revalidates_owned_inventory_and_reviewed_port_before_start(self):
        address = "203.0.113.20"
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as patches:
            root = Path(tmp)
            patches.enter_context(patch.object(gateway, "OWNER", root / "web"))
            patches.enter_context(patch.object(gateway, "SINGLE_STATE", root / "single"))
            patches.enter_context(patch.object(gateway, "CONFIG", root / "ipsec.conf"))
            patches.enter_context(patch.object(gateway, "inspect", return_value={"state": "protocolInstalled"}))
            patches.enter_context(patch.object(gateway, "protocol_inventory", return_value={"awg": (None, {})}))
            patches.enter_context(patch.object(gateway, "native_status", return_value={"state": "protocolInstalled"}))
            patches.enter_context(patch.object(gateway, "native_markers", return_value={}))
            patches.enter_context(patch.dict(sys.modules, routes=SimpleNamespace(PROTOCOLS=())))
            patches.enter_context(patch.dict(gateway.os.environ, SSH_CONNECTION="192.0.2.2 1024 203.0.113.20 22"))
            gateway.OWNER.mkdir()
            (gateway.SINGLE_STATE / "awg").mkdir(parents=True)
            install = {"job": "a" * 32, "bundle": "b" * 64, "install_context": {"instance": "c" * 32}}
            single = SimpleNamespace(
                model=SimpleNamespace(PROTOCOLS=["awg", "xray", "xhttp"]),
                filtering=SimpleNamespace(load=lambda: {"instance": "shared"}),
                runtime=SimpleNamespace(load=lambda method: {"filtering": "shared"}),
                action=Mock(side_effect=lambda req: {"port": 8443} if req["action"] == "plan" else install),
            )
            review = {"method": "xray", "additional": True}
            self.assertEqual(gateway.single_action(single, review, "protocolReview", address, "admin"), {"port": 8443})
            self.assertFalse((gateway.OWNER / "protocol.pending").exists())
            (gateway.SINGLE_STATE / "xhttp").mkdir()
            apply = {**review, "port": 8443}
            with self.assertRaises(gateway.Conflict):
                gateway.single_action(single, apply, "protocolApply", address, "admin")
            self.assertEqual(single.action.call_count, 1)
            (gateway.SINGLE_STATE / "xhttp").rmdir()
            result = gateway.single_action(single, apply, "protocolApply", address, "admin")
            self.assertEqual(result["job"], install["job"])
            self.assertEqual([call.args[0]["action"] for call in single.action.call_args_list], ["plan", "plan", "start"])
            self.assertEqual(single.action.call_args[0][0]["port"], 8443)
            self.assertTrue((gateway.OWNER / "protocol.xray.json").exists())
            self.assertTrue((gateway.SINGLE_STATE / "awg").exists())

    def test_old_web_marker_and_verified_android_receipt_share_management(self):
        address = "203.0.113.20"
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as patches:
            root = Path(tmp)
            for label, path in (("OWNER", "owner"), ("SINGLE_STATE", "single"),
                                ("CONFIG", "ipsec.conf"), ("PAIR_MANIFEST", "pair/manifest.json")):
                patches.enter_context(patch.object(gateway, label, root / path))
            patches.enter_context(patch.object(gateway, "require_secure_directory"))
            patches.enter_context(patch.object(gateway, "valid_address", side_effect=lambda value: value == address))
            patches.enter_context(patch.object(gateway, "read_owned", side_effect=lambda path, limit: path.read_bytes()))
            gateway.OWNER.mkdir()
            for method, job, instance, port in (("awg", "a" * 32, "b" * 32, 51820),
                                                 ("xray", "c" * 32, "d" * 32, 443)):
                bundle = "e" * 64
                state = gateway.SINGLE_STATE / method / "state.json"
                state.parent.mkdir(parents=True)
                state.write_text(json.dumps({
                    "owner": "rookstride-single-v1", "protocol": method, "server": address,
                    "instance": instance, "port": port, "filtering": "filter-fixture",
                }))
                status = gateway.SINGLE_STATE / "jobs" / job / "status.json"
                status.parent.mkdir(parents=True)
                status.write_text(json.dumps({
                    "state": "complete", "job": job, "protocol": method, "bundle": bundle,
                    "install_context": {"instance": instance, "source": bundle},
                }))
                if method == "awg":
                    (gateway.OWNER / "protocol.json").write_text(json.dumps({
                        "address": address, "method": method, "job": job, "instance": instance, "bundle": bundle,
                    }))
            report = gateway.inspect(address)
            self.assertEqual(report["method"], "awg")
            self.assertEqual(report["installedMethods"], ["awg", "xray"])
            self.assertEqual(gateway.protocol_status(address, "xray")["port"], 443)
            (gateway.SINGLE_STATE / "jobs" / ("c" * 32) / "status.json").unlink()
            self.assertEqual(gateway.protocol_status(address)["installedMethods"], ["awg"])
            with self.assertRaises(gateway.Conflict):
                gateway.protocol_status(address, "xray")


class ProtocolMaintenance(unittest.TestCase):
    def setUp(self):
        self.filters = {
            "standard": ("Standard", "https://lists.example.test/standard"),
            "strong": ("Strong", "https://lists.example.test/strong"),
        }
        self.protection = True
        self.report = {"queries": 13, "blocked": 3, "privateValue": "fixture"}
        self.loaded = [
            {"name": "Standard", "url": self.filters["standard"][1], "enabled": True, "rules_count": 9},
            {"name": "Strong", "url": "https://custom.example.test/example", "enabled": True, "rules_count": 15},
            {"name": "Strong", "url": self.filters["strong"][1], "enabled": True, "rules_count": 0},
        ]
        self.filtering = SimpleNamespace(
            FILTERS=self.filters,
            load=Mock(return_value={"instance": "same-filter"}),
            api=Mock(side_effect=self.filter_status),
        )
        self.single = SimpleNamespace(
            runtime=SimpleNamespace(load=Mock(return_value={"filtering": "same-filter"})),
            filtering=self.filtering,
            action=Mock(return_value=self.report),
        )

    def filter_status(self, path):
        if path == "stats":
            return {"num_dns_queries": 13, "num_blocked_filtering": 3, "privateValue": "fixture"}
        if path == "filtering/status":
            return {"filters": self.loaded}
        if path == "dns_info":
            return {"protection_enabled": self.protection}
        self.fail("Unexpected private filter endpoint")

    def test_protocol_filter_uses_loaded_list_identity_and_verifies_each_change(self):
        first = gateway.protocol_filter(self.single, "awg", {})
        self.assertEqual(first, {"presets": ["standard"], "queries": 13,
                                 "blocked": 3, "protectionEnabled": True})
        self.single.action.assert_not_called()
        with self.assertRaises(gateway.Conflict):
            gateway.protocol_filter(self.single, "awg", {"level": "strong"})
        self.loaded[-1]["rules_count"] = 11
        second = gateway.protocol_filter(self.single, "awg", {"level": "strong"})
        self.assertIn("strong", second["presets"])
        self.single.action.assert_called_with({"action": "adguard", "protocol": "awg", "level": "strong"})
        with self.assertRaises(gateway.Conflict):
            gateway.protocol_filter(self.single, "awg", {"enabled": False})
        self.protection = False
        third = gateway.protocol_filter(self.single, "awg", {"enabled": False})
        self.assertIs(third["protectionEnabled"], False)
        self.single.action.assert_called_with({"action": "adguard", "protocol": "awg", "enabled": False})

    def test_protocol_filter_refuses_other_owners_and_unapproved_inputs(self):
        for fields in ({"level": "custom"}, {"enabled": 1}):
            with self.subTest(fields=fields), self.assertRaises(gateway.GuardError):
                gateway.protocol_filter(self.single, "xray", fields)
        self.filtering.load.return_value = {"instance": "changed-filter"}
        with self.assertRaises(gateway.Conflict):
            gateway.protocol_filter(self.single, "xray", {"enabled": True})
        self.single.action.assert_not_called()

    def test_xhttp_dns_repair_dry_runs_and_restores_the_config_on_a_failed_probe(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "runtime" / "server.json"
            path.parent.mkdir()
            original = '{"route": "legacy", "users": ["admin", "guest"]}\n'
            path.write_text(original)
            state = {"protocol": "xhttp", "filtering": "same-filter", "port": 443}
            updated = {**state, "dns_transport": "direct-v1"}
            self.single.model = SimpleNamespace(DIRECT_DNS="direct-v1", xray_server=Mock(
                side_effect=lambda config, _: {**json.loads(original),
                    "route": "direct" if "dns_transport" in config else "legacy"}))
            self.single.ensure_idle = Mock()
            self.filtering.ready = Mock(return_value=True)
            runtime = self.single.runtime
            runtime.load.return_value = state
            runtime.directory = Mock(return_value=root)
            runtime.ROOT = root
            runtime.atomic = lambda target, value: target.write_text(value)
            runtime.user_updates = SimpleNamespace(ensure_no_runtime_update=Mock())
            runtime.save = Mock()
            runtime.reality_session_ready = Mock(side_effect=[False, True])

            def command(args, timeout):
                if "-test" in args:
                    self.assertEqual(path.read_text(), original)
                    self.assertEqual(json.loads(Path(args[-1]).read_text())["route"], "direct")

            runtime.command = Mock(side_effect=command)
            with patch.object(gateway, "read_owned", side_effect=lambda target, _: target.read_bytes()):
                self.assertTrue(gateway.protocol_filter(self.single, "xhttp", {}, browser_xhttp=True)["dnsRepairNeeded"])
                with self.assertRaises(gateway.GuardError):
                    gateway.protocol_filter(self.single, "xhttp", {"repairDns": True})
                with self.assertRaisesRegex(ValueError, "connection check failed"):
                    gateway.protocol_filter(self.single, "xhttp", {"repairDns": True}, browser_xhttp=True)
                self.assertEqual(path.read_text(), original)
                runtime.save.assert_not_called()
                restart = ["systemctl", "restart", "rookstride-single-xhttp"]
                self.assertEqual([call.args[0] for call in runtime.command.call_args_list].count(restart), 2)
                result = gateway.protocol_filter(self.single, "xhttp", {"repairDns": True}, browser_xhttp=True)
                self.assertFalse(result["dnsRepairNeeded"])
                runtime.save.assert_called_once_with(updated)
                self.assertEqual(json.loads(path.read_text()), {"route": "direct", "users": ["admin", "guest"]})
                runtime.load.return_value = updated
                runtime.command.reset_mock()
                self.assertFalse(gateway.protocol_filter(self.single, "xhttp", {"repairDns": True}, browser_xhttp=True)["dnsRepairNeeded"])
                runtime.command.assert_not_called()

    def test_protocol_usage_scopes_and_withholds_private_rows(self):
        for method, kind, scope, profiles in (
            ("awg", "handshake", "interface", 1),
            ("openvpn", "sessions", "active-sessions", 1),
            ("xray", "traffic", "daemon", None),
            ("hysteria2", "sessions", "daemon", 1),
        ):
            with self.subTest(method=method):
                self.single.action.return_value = {
                    "protocol": method, "statistics_kind": kind, "monitoring_available": True,
                    "running": True, "recent_peers": 1,
                    "connections": [
                        {"user": "fixture-one", "upload": 4, "download": 7, "generation": "internal"},
                        {"user": "fixture-two", "upload": 3, "download": 5, "vpn_addresses": ["192.0.2.1"]},
                    ],
                }
                self.assertEqual(gateway.protocol_usage(self.single, method),
                                 {"available": True, "kind": kind, "scope": scope,
                                  "profiles": profiles, "upload": 7, "download": 12})
                self.single.action.assert_called_with({"action": "status", "protocol": method})

    def test_protocol_usage_leaves_unavailable_or_malformed_monitoring_unavailable(self):
        report = {"protocol": "awg", "statistics_kind": "handshake", "running": True,
                  "monitoring_available": True, "recent_peers": 0}
        for fields in (
            {"monitoring_available": False, "connections": []},
            {"statistics_kind": "traffic", "connections": []},
            {"connections": [{"upload": False, "download": 10}]},
            {"connections": [{"upload": 1 << 53, "download": 10}]},
            {"connections": [{"upload": (1 << 53) - 1, "download": 10}, {"upload": 1, "download": 0}]},
            {"recent_peers": 1, "connections": []},
        ):
            with self.subTest(fields=fields):
                self.single.action.return_value = {**report, **fields}
                self.assertEqual(gateway.protocol_usage(self.single, "awg"), {"available": False})
        self.single.action.return_value = None
        self.assertEqual(gateway.protocol_usage(self.single, "awg"), {"available": False})

    def test_account_counters_merge_connections_and_exclude_unknown_and_revoked_logins(self):
        self.single.action.return_value = {
            "protocol": "openvpn", "statistics_kind": "sessions", "monitoring_available": True,
            "running": True, "recent_peers": 3,
            "connections": [
                {"user": "admin", "upload": 3, "download": 6, "generation": "private"},
                {"user": "admin", "upload": 2, "download": 4, "vpn_addresses": ["192.0.2.1"]},
                {"user": "revoked", "upload": 7, "download": 5},
            ],
        }
        with patch.object(gateway, "protocol_roster", return_value={"users": ["admin", "unseen"]}):
            report = gateway.protocol_usage(self.single, "openvpn", by_account=True)
        self.assertEqual(report["upload"], 12)
        self.assertEqual(report["accounts"], [{"login": "admin", "upload": 5, "download": 10}])

    def test_maintenance_refuses_unverified_gateway_before_native_helper(self):
        for action in ("protocolFilter", "protocolUsage"):
            with self.subTest(action=action), \
                 patch.object(gateway, "protocol_status", return_value={"state": "protocolFailed"}), \
                 self.assertRaises(gateway.Conflict):
                gateway.single_action(self.single, {}, action, "192.0.2.1", None)
        self.single.action.assert_not_called()


class GuestLifecycle(unittest.TestCase):
    def setUp(self):
        import_path = str(WEB.parent / "server")
        sys.path.insert(0, import_path)
        self.addCleanup(sys.path.remove, import_path)
        from rookstride import admin
        self.admin = admin
        self.guard = Mock()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = Path(tmp.name)
        self.marker = {"login": "owner", "uuid": "20000000-0000-0000-0000-000000000001"}
        secrets = folder / "test-users"
        secrets.write_text('owner : EAP "only-a-test"\n')
        def local_reader(path, limit, private=False):
            return path.open("rb")
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for target, name, value in ((admin, "STATE", folder), (admin, "SECRETS", secrets),
                                    (admin, "PAIR_ROOT", folder / "unused"),
                                    (admin, "run", Mock(return_value="")), (admin, "sessions", Mock(return_value=[])),
                                    (gateway, "owned_file", local_reader), (gateway, "require_secure_directory", Mock())):
            stack.enter_context(patch.object(target, name, value))

    def action(self, action, **fields):
        return gateway.guest_action(self.admin, self.guard, {"action":action, "address":"203.0.113.1", **fields},
                                    self.marker, b"fake public certificate")

    def test_download_grant_revoke_and_revision(self):
        first = self.action("guests")
        self.assertEqual(first["guests"], [])
        second = self.action("grant", login="family", vpnPassword="a test", revision=first["revision"])
        self.assertEqual(second["guests"], ["family"])
        self.assertNotEqual(first["revision"], second["revision"])
        self.assertNotIn("a test", json.dumps(second))
        owner = self.action("profile")["profile"]
        guest = self.action("profile", login="family")["profile"]
        self.assertNotEqual(owner["uuid"], guest["uuid"])
        self.assertEqual(guest, self.action("profile", login="family")["profile"])
        self.assertEqual(guest["local"], {"eap_id":"family"})
        with self.assertRaises(gateway.Conflict):
            self.action("revoke", login="family", revision=first["revision"])
        third = self.action("revoke", login="family", revision=second["revision"])
        self.assertEqual(third["guests"], [])
        self.assertNotEqual(first["revision"], third["revision"])
        with self.assertRaises(gateway.Conflict):
            self.action("profile", login="family")

    def test_guest_password_rotation_preserves_profile_and_other_users(self):
        initial = self.action("guests")
        first = self.action("grant", login="one", vpnPassword="old secret", revision=initial["revision"])
        second = self.action("grant", login="two", vpnPassword="separate secret", revision=first["revision"])
        profile = self.action("profile", login="one")["profile"]
        with patch.object(gateway, "read_owned", return_value=b"PAIR_EXIT=NO\n"):
            self.assertEqual(self.action("profile", login="owner", includeVpnPassword=True)["profile"]["local"],
                             {"eap_id": "owner", "shared_secret": "only-a-test"})
            self.assertEqual(self.action("profile", login="one", includeVpnPassword=True)["profile"]["local"],
                             {"eap_id": "one", "shared_secret": "old secret"})
        with self.assertRaises(gateway.Conflict):
            self.action("rotate", login="one", vpnPassword="new secret", revision=first["revision"])
        with self.assertRaises(gateway.Conflict):
            self.action("rotate", login="owner", vpnPassword="new secret", revision=second["revision"])
        rotated = self.action("rotate", login="one", vpnPassword="new secret", revision=second["revision"])
        self.assertEqual(rotated["guests"], ["one", "two"])
        self.assertNotEqual(second["revision"], rotated["revision"])
        self.assertEqual(self.action("profile", login="one")["profile"], profile)
        secrets = self.admin.SECRETS.read_text()
        self.assertNotIn("old secret", secrets)
        self.assertIn("new secret", secrets)
        self.assertIn("separate secret", secrets)
        with patch.object(gateway, "read_owned", return_value=b"PAIR_EXIT=NO\n"):
            current = self.action("profile", login="one", includeVpnPassword=True)
            self.assertEqual(current["profile"]["local"], {"eap_id": "one", "shared_secret": "new secret"})
            self.assertNotIn("separate secret", json.dumps(current))
            self.action("revoke", login="one", revision=rotated["revision"])
            with self.assertRaises(gateway.Conflict):
                self.action("profile", login="one", includeVpnPassword=True)
            self.admin.SECRETS.write_text('owner : EAP 0x1234\n')
            self.assertEqual(self.action("profile", login="owner", includeVpnPassword=True)["profile"]["local"], {"eap_id": "owner"})
        with patch.object(gateway, "read_owned", return_value=b"PAIR_EXIT=YES\n"), self.assertRaises(gateway.Conflict):
            self.action("profile", login="owner", includeVpnPassword=True)

    def test_owner_unknown_duplicate_and_wrong_revision_rejected(self):
        revision = self.action("guests")["revision"]
        for req in ({"action":"grant", "login":"owner", "vpnPassword":"test", "revision":revision},
                    {"action":"revoke", "login":"owner", "revision":revision},
                    {"action":"revoke", "login":"missing", "revision":revision},
                    {"action":"grant", "login":"guest", "vpnPassword":"test", "revision":"old"}):
            with self.assertRaises(gateway.Conflict):
                self.action(**req)
        rev = self.action("grant", login="guest", vpnPassword="test", revision=revision)["revision"]
        with self.assertRaises(gateway.Conflict):
            self.action("grant", login="guest", vpnPassword="replacement", revision=rev)
        self.assertEqual(self.action("guests")["revision"], rev)

    def test_label_edits_are_revision_bound_and_preserve_password_and_other_label(self):
        before = self.action("guests")
        original = self.admin.SECRETS.read_bytes()
        changed = self.action("editLabel", login="owner", field="person", value="Mina", revision=before["revision"])
        self.assertEqual(changed["labels"]["owner"], {"person": "Mina", "device": "Shared login"})
        self.assertNotEqual(before["revision"], changed["revision"])
        with self.assertRaises(gateway.Conflict):
            self.action("editLabel", login="owner", field="device", value="Tablet", revision=before["revision"])
        for login, field in (("missing", "person"), ("owner", "password")):
            with self.assertRaises(gateway.Conflict):
                self.action("editLabel", login=login, field=field, value="Tablet", revision=changed["revision"])
        after = self.action("editLabel", login="owner", field="device", value="Tablet", revision=changed["revision"])
        self.assertEqual(after["labels"]["owner"], {"person": "Mina", "device": "Tablet"})
        self.assertEqual(self.admin.SECRETS.read_bytes(), original)

    def test_active_revocation_warning_reaches_caller(self):
        rev = self.action("guests")["revision"]
        rev = self.action("grant", login="guest", vpnPassword="test", revision=rev)["revision"]
        with patch.object(self.admin, "sessions", side_effect=OSError("test")):
            response = self.action("revoke", login="guest", revision=rev)
            self.assertIs(response["activeSessionsUncertain"], True)
            self.assertEqual(response["guests"], [])


if __name__ == "__main__":
    unittest.main()
