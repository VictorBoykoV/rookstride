"""Fixed remote actions for one Rookstride IKEv2 gateway. JSON on stdin/stdout."""
import base64
import contextlib
import datetime
import fcntl
import gzip
import hashlib
import hmac
import importlib.util
import io
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import struct
import sqlite3
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C"}
SUPPORTED_LTS = ("22.04", "24.04", "26.04")
OWNER = Path("/var/lib/rookstride-web-gateway")
LOCK = Path("/run/rookstride-management.lock")
PAIR_LOCKS = (Path("/run/rookstride-lifecycle.lock"), Path("/run/rookstride-pair.lock"))
PAIR_MANIFEST = Path("/etc/rookstride-pair/manifest.json")
PAIR_RELEASE = Path("/opt/rookstride-pair")
PAIR_RECIPE_FOLDERS = ("server", "twohop", "gateway", "single")
MAX_PAIR_RECIPE_BYTES = 8 * 1024 * 1024
MAX_PAIR_SNAPSHOT_BYTES = 1572864 + 4096
PAIR_RECIPE_DIGEST = "2391c81f8f6bd9d7e1a97fa728d23d1238a956e612e46931baef748999f9bfe7"
PAIR_RECIPE_DIGESTS = (PAIR_RECIPE_DIGEST, "7adff462e515e1646405707bc303b2ba07cbc824de84ebfe40199b82d98f3247",
                       "299dabcf6f7ec144d3abd19b8f43a54cbe20a5c42496e32ee77b45dd19ad1780")
PAIR_UBUNTU_FIELDS = {"pair", "role", "operation"}
PAIR_ENTRY_PORTS = {
    "awg": 51820, "ikev2": 500, "openvpn": 1194, "xray": 443, "xhttp": 443,
    "hysteria2": 443, "outline": 443, "shadowsocks": 443, "trusttunnel": 443, "naive": 443,
}
PAIR_EXIT_PORTS = {**PAIR_ENTRY_PORTS, "awg": 443}
PAIR_TOPOLOGY_FIELDS = {"pair", "role", "server", "exit_host", "engine",
                        "entry_protocol", "exit_protocol", "vpn_port", "tunnel_port"}
PAIR_ROUTE_FIELDS = {"client_pool": "10.66.0.0/24", "test_ip": "10.249.255.254",
                     "entry_address": "10.253.0.2/30", "exit_address": "10.253.0.1/30", "route_table": 51831}
PAIR_ROUTE_WORKERS = {"hysteria2", "outline", "shadowsocks", "trusttunnel", "naive"}
PAIR_ROUTE_PINS_SHA256 = "c71cc218031ec9a0cb290a9cf4724ab0183028df421634d966c76031e7d1e626"
PAIR_ROUTE_WORKER_ROOT = Path("/opt/rookstride-routes")
CA = Path("/etc/ipsec.d/cacerts/single-vps-ca.pem")
EXPORTED_CA = Path("/root/single-vps-vpn/ca.pem")
CONFIG = Path("/etc/ipsec.conf")
UNITS = ("strongswan-starter", "unbound", "adguardhome", "single-vps-vpn-dns-address", "single-vps-vpn-firewall")
PINNED = {
    "gateway/scripts/install.sh": "4da63065224e207a072bc553c5b6eb3090ea7bf81396ec90ca2756c9c6450970",
    "gateway/scripts/prepare-adguard.py": "12b9338af018a3dcee66c1a664d4ce2b0c0b0c570ef9ab619fb7699df213987d",
    "gateway/scripts/public-artifact-cache.py": "3d83248a4f6ef3bedfaca63771950c7a96a9967cfcf88b142dd399570ab28226",
    "gateway/scripts/render-adguard-config.py": "d9e1e9dbd24e23f78de51228524eb0f647f2ab660315673230f9f7fcb6ec4742",
    "gateway/scripts/ubuntu_support.py": "eb5762e73f0b7b6c52c918bbd932a977b25b6c761f67eaffe2a408393dcf3a61",
    "gateway/scripts/validate-inputs.py": "0b180453f0afae20f42da1f83e84c1b713dbc8f8bdae8a78e7f2d1b75e14baeb",
    "gateway/scripts/verify.sh": "1e26c5a871d35ce1fe912d6f4c6d8c7707416b2f0dd1508e9192d86ce45e7f93",
    "gateway/scripts/vpn-firewall": "ca4cb96fc1a2922346b26d3dc66ad98520400a00e5f8f5b455e01b8922d64151",
    "gateway/systemd/adguardhome.service": "58e72d92bc6a8c5ebf913e1aec28e8f1bb3e8eeb6f47a9f908b8f32338153eb5",
    "gateway/systemd/single-vps-vpn-firewall.service": "97386c4fe4b91f98e9037fa1ba42c4365e81d9b7f925531413991ad94591c85c",
    "gateway/templates/AdGuardHome.yaml": "37238a1d084a93e8cb85946845fd005f6db625ee3d83337ce0d3f6c1c2d4f68e",
    "server/ike_packages.py": "35b8b1553156c0c0ed07c6d21dafb4d5236709a2447daae05a6ec12ca92be11e",
    "server/rookstride/passwords.py": "40fb1a3aa397382f9bfe9f0594bbf278ba75628070c9b97233d44f9752e92236",
}
GUEST_PINNED = {
    "server/ike_public.py": "6fefb816f191dab1c23f17b5443b9a4ee8ace36b89de16697a8b6a5570020a6a",
    "server/rookstride/__init__.py": "a0b2ecc7bdf77a0c54aa31a67bed2176f5568e2170bcb6ff0bb897343ed55ac2",
    "server/rookstride/admin.py": "f020b9fc6c5e4b36e1ca7e8e097498fbe0616be5023ebc94248067eb2ddaa5e7",
    "server/rookstride/engine_guard.py": "741b990fef0557ff93cc6ecc9039b2dc06abd8b6d8d405bec09a17ac9cadce98",
    "server/rookstride/passwords.py": "40fb1a3aa397382f9bfe9f0594bbf278ba75628070c9b97233d44f9752e92236",
    "server/rookstride/usage.py": "654b58bcf9fa62a114bb4724d3949a7effb9e0035866f296d8f68b4398e90222",
    "server/rookstride/vici.py": "66757e84369b33ef7240f3b1d471c01b1a39884ef9c1d8d6a0e4651a296f01e8",
}
LIFECYCLE_PINNED = {
    "reinstall/run.py": "7e79642236e788e7d795ab4b19163e7ba7e9e4f30aa2b2c2fd83348fc578862b",
    "server/ike_packages.py": PINNED["server/ike_packages.py"],
    "server/reset.py": "21de6ae749f9029a035d8f40c4522a3e42723efae420494c53d9a57bc3311722",
    "single/access.py": "2759c77190470ec8a6167ae58934218a9bebf3db69ba65b098d78b9e8a14cef8",
    "single/model.py": "2af18d0133cc24a73d2f83dec1f1e4cea69d4f0050f182fcb0a16ddfedcfde44",
    "single/user_updates.py": "6c9df75636df77b2ae0a05d075df274bf9c18a306ea9b2e873a5b50c5e274000",
}
REINSTALL_BUNDLE_DIGEST = "3eef510612fc83574cb79ebd4fb76f1a383a4a66cd66f21cd5c1d9b68343489b"
REINSTALL_STATE = Path("/var/lib/rookstride-reinstall")
REINSTALL_RESULT = Path("/etc/rookstride-reinstall-result.json")
SINGLE_BUNDLE_DIGEST = "d4df95b0ce4c68443d68f20f9739d67083c297ea8c2085783121d0a991bd7cc1"
SINGLE_STATE = Path("/var/lib/rookstride-single")
SINGLE_METHODS = ("awg", "xray", "openvpn", "xhttp", "hysteria2", "outline", "shadowsocks", "trusttunnel", "naive")
# Limit the Android recipe to files and services created by this browser installer.
WEB_RESET_PATHS = frozenset((
    "/etc/ipsec.conf", "/etc/ipsec.secrets", "/etc/single-vps-vpn", "/root/single-vps-vpn",
    "/etc/ipsec.d/cacerts/single-vps-ca.pem", "/etc/ipsec.d/certs/single-vps-server-cert.pem",
    "/etc/ipsec.d/private/single-vps-server-key.pem", "/etc/unbound/unbound.conf.d/single-vps-vpn.conf",
    "/etc/sysctl.d/90-single-vps-vpn.conf", "/etc/systemd/system/single-vps-vpn-dns-address.service",
    "/etc/systemd/system/single-vps-vpn-firewall.service", "/etc/systemd/system/adguardhome.service",
    "/usr/local/sbin/single-vps-vpn-firewall", "/var/lib/AdGuardHome", "/opt/AdGuardHome", "/run/charon.vici",
))
# Includes inactive installs and all fixed paths the recipe will write or reuse.
CONFLICTS = (
    "/etc/ipsec.conf", "/etc/ipsec.secrets", "/etc/ipsec.d", "/etc/swanctl",
    "/etc/single-vps-vpn", "/root/single-vps-vpn", "/etc/strongswan.conf",
    "/etc/unbound", "/opt/AdGuardHome", "/var/lib/AdGuardHome",
    "/etc/openvpn", "/etc/wireguard", "/etc/amnezia", "/opt/amnezia",
    "/etc/xray", "/usr/local/etc/xray", "/etc/hysteria", "/etc/sing-box",
    "/etc/rookstride*", "/opt/rookstride*", "/var/lib/rookstride*",
    "/etc/twohop*", "/opt/twohop*", "/var/lib/twohop*", "/var/lib/docker",
    "/etc/sysctl.d/90-single-vps-vpn.conf", "/usr/local/sbin/single-vps-vpn-firewall",
    "/etc/systemd/system/single-vps-vpn*", "/etc/systemd/system/adguardhome.service",
    "/etc/systemd/system/rookstride*", "/usr/lib/systemd/system/adguardhome.service",
)
WRITABLE_PARENTS = (
    "/etc", "/root", "/var/lib", "/opt", "/run", "/usr/local/sbin",
    "/etc/sysctl.d", "/etc/systemd/system",
)
POOL_NETWORKS = tuple(map(ipaddress.ip_network, ("10.252.0.0/24", "10.254.0.1/32", "fd42:252::/64")))
# Match the client pool, bridge subnet and test source in server/pair.py's
# native-v2 plan. Applying the pair also requires its own recipe preflight.
PAIR_NETWORKS = tuple(map(ipaddress.ip_network, ("10.66.0.0/24", "10.253.0.0/30", "10.249.255.254/32")))
SINGLE_NETWORKS = tuple(map(ipaddress.ip_network, (
    "10.67.0.0/24", "10.68.0.0/24", "10.255.253.1/32", "fd42:670::/64", "fd42:680::/64",
)))
MAX_REQUEST = 256 * 1024
MAX_REINSTALL_REQUEST = 640 * 1024
MAX_RUNTIME_ARCHIVE = 16 * 1024 * 1024
MAX_RUNTIME_COMPONENT = 96 * 1024 * 1024
# Ubuntu provider image with an idle Docker 29 iptables-nft bridge.
STOCK_DOCKER_FIREWALL_SHA256 = "20c9408a2bcf97f1d0afb761558374f9c4ef5076a4f305bdc4e9bc5459d8c3b3"
RUNTIME_FILES = {
    "rook-routes": ("bytes", "sha256"),
    "libcronet.so": ("library_bytes", "library_sha256"),
}


class GuardError(ValueError):
    """Only fixed, nonsecret messages may be returned to the caller."""


class Conflict(GuardError):
    """An account action no longer matches the reviewed state."""


class PairSnapshotChanged(Conflict):
    """The verified pair recovery identity differs from the review."""


class RecipeFailure(GuardError):
    """Identify the failed stage without returning commands or subprocess output."""


def result(state, message):
    return {"state": state, "message": message}


def run(args):
    return subprocess.run(args, env=SAFE_ENV, cwd="/", stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True, timeout=12, check=True).stdout


def require_secure_directory(path):
    path = Path(path)
    for directory in reversed([path, *path.parents]):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise GuardError("A system directory has unexpected ownership or permissions.")


@contextlib.contextmanager
def owned_file(path, limit, private=False):
    require_secure_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & (0o077 if private else 0o022) or info.st_size > limit):
            raise GuardError("A managed file has changed. Review this server.")
        yield handle


def read_owned(path, limit):
    with owned_file(path, limit) as handle:
        data = handle.read(limit + 1)
        if len(data) > limit:
            raise GuardError("A managed file exceeds its expected size.")
        return data


def eligible_version():
    if os.geteuid() != 0 or platform.system() != "Linux" or platform.machine() not in ("aarch64", "x86_64"):
        return None
    release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    version = release.get("VERSION_ID", "").strip('"')
    if (release.get("ID", "").strip('"') == "ubuntu" and version in SUPPORTED_LTS
            and Path("/run/systemd/system").is_dir()
            and all(Path(name).is_file() for name in ("/usr/bin/python3", "/usr/bin/apt-get", "/usr/bin/dpkg",
                                                      "/usr/bin/systemctl", "/usr/bin/ss", "/usr/sbin/ip"))):
        return version
    return None


def valid_address(value):
    if not isinstance(value, str):
        return False
    try:
        addr = ipaddress.IPv4Address(value)
        return addr.is_global and not addr.is_multicast and str(addr) == value
    except ValueError:
        return False


def bundle(files, pins=PINNED):
    if not isinstance(files, dict) or set(files) != pins.keys():
        raise GuardError("The installer bundle is incomplete or unexpected.")
    unpacked = {}
    for name, digest in pins.items():
        value = files[name]
        if not isinstance(value, str) or len(value) > MAX_REQUEST:
            raise GuardError("The installer bundle is invalid.")
        try:
            raw = base64.b64decode(value, validate=True)
        except ValueError:
            raise GuardError("The installer bundle is invalid.") from None
        if hashlib.sha256(raw).hexdigest() != digest:
            raise GuardError("The installer bundle does not match the reviewed recipe.")
        unpacked[name] = raw
    return unpacked


def stage_files(tree, files):
    for name, data in files.items():
        dest = tree / name
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        dest.write_bytes(data)
        dest.chmod(0o700 if name.endswith(".sh") else 0o600)


def containerd_loopback(port, processes):
    pids = re.findall(r'\("containerd",pid=([1-9][0-9]*),', processes)
    if len(pids) != 1:
        return False
    try:
        low, high = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
        if not 1024 <= low <= int(port) <= high <= 65535:
            return False
        pid = run(["/usr/bin/systemctl", "show", "--value", "--property=MainPID", "containerd.service"]).strip()
        if pid != pids[0]:
            return False
        executable = Path("/usr/bin/containerd")
        info = executable.lstat()
        return (stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                and executable.samefile(Path("/proc") / pid / "exe"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def reserved_socket_or_application(rows, ssh_port, private_dns=(), native_listeners=None):
    # ss -H -lntup gives protocol, state, queues, local, peer, process names.
    found_ssh = False
    proxy_owners = {name for allowed in (native_listeners or {}).values() for name in allowed} & {
        "xray", "rook-routes", "trusttunnel_end", "trusttunnel_endpoint",
    }
    if proxy_owners & {"trusttunnel_end", "trusttunnel_endpoint"}:
        proxy_owners.add("rook-routes")  # TrustTunnel uses this loopback forwarder.
    for row in rows.splitlines():
        columns = row.split(None, 6)
        if len(columns) < 7:
            return True
        proto, endpoint, owners = columns[0], columns[4], set(re.findall(r'\("([^"]+)",pid=', columns[6]))
        host, sep, port = endpoint.rpartition(":")
        host = host.strip("[]").split("%")[0]
        if not sep or not port.isdigit() or not owners:
            return True
        if proto == "tcp" and port == ssh_port and owners <= {"sshd", "systemd"}:
            found_ssh = True
            continue
        if (proto, host, port) in private_dns and owners == {"AdGuardHome"}:
            continue
        if native_listeners is not None:
            # The IKE listener, IKE DNS and Unbound endpoints are reserved even
            # when a verified sibling owns the conflicting socket.
            ike_port = (proto == "udp" and port in {"500", "4500"}) or port in {"53", "5353", "3000"}
            owned_listener = native_listeners.get((proto, port), set())
            local_proxy = host in {"127.0.0.1", "::1"} and owners <= proxy_owners
            if not ike_port and (owners <= owned_listener or local_proxy):
                continue
            if (not ike_port and proto == "tcp" and host in {"127.0.0.1", "::1"}
                    and owners == {"containerd"} and {"docker-proxy"} in native_listeners.values()
                    and containerd_loopback(port, columns[6])):
                continue
        if port == "53" and host in {"127.0.0.53", "127.0.0.54"} and owners <= {"systemd-resolve", "systemd-resolved"}:
            continue
        if proto == "udp" and port == "5353" and host in {"0.0.0.0", "::", "*"} and owners <= {"systemd-resolve", "systemd-resolved"}:
            continue
        if proto == "udp" and port in {"68", "546"} and owners <= {"systemd-network", "systemd-networkd", "dhclient", "dhcpcd", "NetworkManager"}:
            continue
        if proto == "udp" and port == "323" and host in {"127.0.0.1", "::1"} and owners == {"chronyd"}:
            continue
        return True
    return not found_ssh


def conflicting_route(routes, pools=POOL_NETWORKS):
    for record in routes:
        destination = record.get("dst", "default")
        if destination == "default":
            continue
        network = ipaddress.ip_network(destination, strict=False)
        if network.prefixlen and any(network.overlaps(pool) for pool in pools if pool.version == network.version):
            return True
    return False


def unstarted_reinstall_review_storage():
    try:
        require_secure_directory(REINSTALL_STATE)
        if REINSTALL_STATE.lstat().st_mode & 0o077:
            return False
        for path in REINSTALL_STATE.iterdir():
            if path.name == "plan.json":
                plan = private_reinstall_plan()
                if (not isinstance(plan, dict)
                        or set(plan) != {"version", "job", "scope", "token", "fingerprint", "expires"}
                        or plan["version"] not in SUPPORTED_LTS or not is_hex_id(plan["job"], 32)
                        or not is_hex_id(plan["token"], 64) or not isinstance(plan["scope"], dict)
                        or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", plan["fingerprint"])
                        or type(plan["expires"]) not in (int, float)):
                    return False
                continue
            if not re.fullmatch(r"planned-[a-f0-9]{32}", path.name):
                return False
            require_secure_directory(path)
            if (path.lstat().st_mode & 0o077
                    or {file.name for file in path.iterdir()} != {"ssh_host_ecdsa_key", "ssh_host_ecdsa_key.pub"}):
                return False
            with owned_file(path / "ssh_host_ecdsa_key", 4096, private=True), \
                    owned_file(path / "ssh_host_ecdsa_key.pub", 4096):
                pass
        return True
    except (OSError, ValueError, TypeError):
        return False


def invalidate_unstarted_reinstall_review():
    plan = REINSTALL_STATE / "plan.json"
    if os.path.lexists(plan) and unstarted_reinstall_review_storage():
        plan.unlink()


def has_conflicting_files(allow_docker=False, allow_reinstall_review=False):
    for pattern in CONFLICTS:
        if allow_docker and pattern == "/var/lib/docker":
            continue
        if "*" in pattern:
            for path in Path("/").glob(pattern[1:]):
                if path == REINSTALL_RESULT and verified_reinstall_receipt(eligible_version()):
                    continue
                if path == REINSTALL_STATE and allow_reinstall_review and unstarted_reinstall_review_storage():
                    continue
                return True
        elif os.path.lexists(pattern):
            # exists() alone would allow the installer to follow a dangling link.
            return True
    return False


def only_ssh_ban(rows, ssh_port):
    # Match the complete stock Fail2ban nftables SSH jail. In particular, no
    # other table, forward hook, base policy, destination port or rule is allowed.
    if len(rows) != 4 or any(len(row) != 1 for row in rows):
        return False
    records = {kind: {k: v for k, v in item.items() if k != "handle"}
               for row in rows for kind, item in row.items()}
    family = {"family": "inet"}
    table = {**family, "table": "f2b-table"}
    ban_set = records.get("set", {})
    addresses = ban_set.pop("elem", [])
    if not isinstance(addresses, list) or any(not isinstance(addr, str) for addr in addresses):
        return False
    try:
        for address in addresses:
            ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return records == {
        "table": {**family, "name": "f2b-table"},
        "set": {**table, "name": "addr-set-sshd", "type": "ipv4_addr"},
        "chain": {**table, "name": "f2b-chain", "type": "filter", "hook": "input", "prio": -1, "policy": "accept"},
        "rule": {**table, "chain": "f2b-chain", "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": int(ssh_port)}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@addr-set-sshd"}},
            {"reject": {"type": "icmp", "expr": "port-unreachable"}},
        ]},
    }


def only_iptables_ssh_ban(ipv4, ipv6, rules, ssh_port):
    # nft represents xtables matches as opaque names. Verify their exact
    # arguments in iptables-save and reject rules visible in only one view.
    if not re.fullmatch(r"[1-9][0-9]{0,4}", ssh_port) or int(ssh_port) > 65535 or ssh_port in ("53", "3000"):
        return False
    def saved_lines(text):
        return [re.sub(r" \[\d+:\d+\]$", "", line) for line in text.splitlines()
                if line and not line.startswith("#")]

    if saved_lines(ipv6) or saved_lines(ipv4) != [
        "*filter", ":INPUT ACCEPT", ":FORWARD ACCEPT", ":OUTPUT ACCEPT",
        f"-A INPUT -p tcp -m multiport --dports {ssh_port} -m set --match-set f2b-sshd src "
        "-j REJECT --reject-with icmp-port-unreachable", "COMMIT",
    ]:
        return False
    if len(rules) != 3:
        return False
    records = {}
    for row in rules:
        if not isinstance(row, dict) or len(row) != 1:
            return False
        kind, item = next(iter(row.items()))
        if not isinstance(item, dict) or kind in records:
            return False
        records[kind] = {k: v for k, v in item.items() if k != "handle"}
    expr = records.get("rule", {}).get("expr")
    if not isinstance(expr, list) or len(expr) != 5 or not isinstance(expr[3], dict) or set(expr[3]) != {"counter"}:
        return False
    counter = expr[3]["counter"]
    if not isinstance(counter, dict) or set(counter) != {"packets", "bytes"} or any(
        type(value) is not int or value < 0 for value in counter.values()
    ):
        return False
    table = {"family": "ip", "table": "filter"}
    return records == {
        "table": {"family": "ip", "name": "filter"},
        "chain": {**table, "name": "INPUT", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"},
        "rule": {**table, "chain": "INPUT", "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "protocol"}}, "right": "tcp"}},
            {"xt": {"type": "match", "name": "multiport"}},
            {"xt": {"type": "match", "name": "set"}},
            {"counter": counter},
            {"xt": {"type": "target", "name": "REJECT"}},
        ]},
    }


def provider_ssh_ipset():
    for name in ("iptables-save", "ip6tables-save"):
        executable = shutil.which(name, path=SAFE_ENV["PATH"])
        if not executable or Path(executable).resolve().name != "xtables-nft-multi":
            return False
    for path in (Path("/proc/net/ip_tables_names"), Path("/proc/net/ip6_tables_names")):
        if path.exists() and path.read_text().strip():
            return False
    executable = shutil.which("ipset", path=SAFE_ENV["PATH"])
    if not executable or run([executable, "list", "-name"]).splitlines() != ["f2b-sshd"]:
        return False
    metadata = run([executable, "list", "f2b-sshd", "-terse"]).splitlines()
    return ("Name: f2b-sshd" in metadata and "Type: hash:ip" in metadata and "References: 1" in metadata
            and any(re.fullmatch(r"Header: family inet hashsize [1-9]\d* maxelem [1-9]\d* "
                                 r"timeout \d+ bucketsize [1-9]\d* initval 0x[0-9a-fA-F]+", line)
                    for line in metadata))


def docker_firewall_signature(ipv4, ipv6, nft):
    # Compare all rules, including nft rules iptables-save may omit. Ignore
    # volatile counter values and handle numbering. Preserve rule order.
    def iptables_rules(text):
        return [re.sub(r" \[\d+:\d+\]$", "", line) for line in text.splitlines()
                if line and not line.startswith("#")]

    def nft_record(row):
        kind, item = next(iter(row.items()))
        return kind, {key: ([{"counter": {}} if set(expr) == {"counter"} else expr for expr in value]
                            if kind == "rule" and key == "expr" else value)
                      for key, value in item.items() if key != "handle"}

    records = sorted((nft_record(row) for row in nft),
                     key=lambda row: (row[1]["family"], row[1].get("table", ""), row[0],
                                      row[1].get("chain", row[1].get("name", ""))))
    reviewed = [iptables_rules(ipv4), iptables_rules(ipv6), records]
    return hashlib.sha256(json.dumps(reviewed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def idle_docker_image():
    require_secure_directory("/var/lib/docker")
    info = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock"]
    # A stopped container, volume, cached image, Swarm or another network
    # indicates prior use. Only admit the stock, unused provider image.
    return (
        run([*info, "info", "--format", "{{.Containers}} {{.Images}} {{.DockerRootDir}} {{.Swarm.LocalNodeState}}"]).strip()
        == "0 0 /var/lib/docker inactive"
        and not run([*info, "volume", "ls", "-q"]).strip()
        and sorted(run([*info, "network", "ls", "--format", "{{.Name}} {{.Driver}}"]).splitlines())
        == ["bridge bridge", "host host", "none null"]
    )


def guarded_fresh(pools=POOL_NETWORKS, *, allow_ssh_ban=False, allow_reinstall_review=False):
    for directory in WRITABLE_PARENTS:
        require_secure_directory(directory)
    docker = allow_ssh_ban and os.path.lexists("/var/lib/docker")
    if has_conflicting_files(allow_docker=docker, allow_reinstall_review=allow_reinstall_review):
        return False
    units = run(["/usr/bin/systemctl", "list-unit-files", "--type=service", "--no-legend",
                 "--no-pager", "--plain"])
    if docker:
        units = "\n".join(line for line in units.splitlines() if not re.match(r"^docker\.service\s", line))
    if re.search(r"^(?:strongswan|ipsec|openvpn|wg-quick|adguardhome|unbound|xray|sing-box|tailscaled|zerotier|rookstride|docker)[@.\-]",
                 units, re.I | re.M):
        return False
    ssh = os.environ.get("SSH_CONNECTION", "").split()
    if len(ssh) != 4 or not ssh[3].isdigit():
        return False
    sockets = run(["/usr/bin/ss", "-H", "-lntup"])
    if reserved_socket_or_application(sockets, ssh[3]):
        return False
    for af in ("-4", "-6"):
        routes = json.loads(run(["/usr/sbin/ip", "-j", af, "route", "show", "table", "all"]))
        if conflicting_route(routes, pools):
            return False
    # The installer adds its own forwarding and NAT chains. Preserve existing policy.
    iptables = []
    for name in ("iptables-save", "ip6tables-save"):
        executable = shutil.which(name, path=SAFE_ENV["PATH"])
        output = run([executable]) if executable else ""
        iptables.append(output)
    nft = shutil.which("nft", path=SAFE_ENV["PATH"])
    rules = [row for row in json.loads(run([nft, "-j", "list", "ruleset"]))["nftables"]
             if set(row) != {"metainfo"}] if nft else []
    if docker:
        # A stock SSH-only Fail2ban jail may appear as bans are added.
        ban = [row for row in rules if any(item.get("table", item.get("name")) == "f2b-table"
                                            for item in row.values())]
        if ban and not only_ssh_ban(ban, ssh[3]):
            return False
        docker_rules = [row for row in rules if row not in ban]
        if (docker_firewall_signature(*iptables, docker_rules) != STOCK_DOCKER_FIREWALL_SHA256
                or not idle_docker_image()):
            return False
    elif any(re.search(r"^(?:-A |:[\w-]+ (?:-|DROP|REJECT) )", output, re.M) for output in iptables):
        if not (allow_ssh_ban and only_iptables_ssh_ban(*iptables, rules, ssh[3]) and provider_ssh_ipset()):
            return False
    elif rules and not (allow_ssh_ban and only_ssh_ban(rules, ssh[3])):
        return False
    # The recipe adopts an existing adguard account. A fresh target must have none.
    lookup = subprocess.run(["/usr/bin/getent", "passwd", "adguard"], env=SAFE_ENV, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=12)
    return lookup.returncode == 2


def ca_der():
    first = read_owned(CA, 32768)
    if read_owned(EXPORTED_CA, 32768) != first or first.count(b"BEGIN CERTIFICATE") != 1:
        raise GuardError("The original gateway certificate cannot be verified.")
    return ssl.PEM_cert_to_DER_cert(first.decode("ascii"))


def unit_states():
    return {unit: subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", unit], env=SAFE_ENV,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=8).returncode == 0
            for unit in UNITS}


def verified_instance(address, require_active=True):
    marker = json.loads(read_owned(OWNER / "verified.json", 4096))
    if (not isinstance(marker, dict) or marker.get("format") != 1 or not valid_address(marker.get("address"))
            or (address is not None and marker["address"] != address) or not isinstance(marker.get("uuid"), str)
            or not isinstance(marker.get("login"), str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", marker["login"])):
        raise GuardError("The recorded VPN identity does not match this request.")
    uuid.UUID(marker["uuid"])
    ca = ca_der()
    if (hashlib.sha256(ca).hexdigest() != marker.get("caDigest")
            or hashlib.sha256(read_owned(CONFIG, 65536)).hexdigest() != marker.get("configDigest")
            or (require_active and not healthy_units())):
        raise GuardError("The recorded gateway or its services have changed.")
    return marker, ca


def healthy_units():
    return all(unit_states().values())


def session_control_ready():
    return Path("/run/charon.vici").is_socket()


def removed_pair_available(address):
    path = OWNER / "pair.removed.json"
    if not os.path.lexists(path):
        return False
    receipt = json.loads(read_owned(path, 4096))
    if (receipt.get("version") != 1 or not valid_address(receipt.get("address"))
            or (address is not None and receipt["address"] != address)
            or not is_hex_id(receipt.get("pair"), 32)
            or receipt.get("machine") != hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest()
            or any(os.path.lexists(name) for name in (
                "/etc/rookstride-pair", "/opt/rookstride-pair", "/var/lib/rookstride-pair",
                "/etc/ipsec.conf", "/etc/ipsec.secrets", "/etc/single-vps-vpn",
                "/etc/twohop-vpn", "/etc/amnezia", "/opt/AdGuardHome", "/opt/rookstride-filter",
                "/var/lib/rookstride-filter", "/etc/xray", "/usr/local/etc/xray",
            ))
            or any(os.path.lexists(SINGLE_STATE / method) for method in SINGLE_METHODS)):
        return False
    units = run(["/usr/bin/systemctl", "list-units", "--type=service", "--state=active",
                 "--no-legend", "--no-pager", "--plain"])
    if re.search(r"^(?:strongswan|ipsec|openvpn|wg-quick|adguardhome|unbound|xray|sing-box|tailscaled|zerotier|rookstride)[@.\-]",
                 units, re.I | re.M):
        return False
    for family in ("-4", "-6"):
        routes = json.loads(run(["/usr/sbin/ip", "-j", family, "route", "show", "table", "all"]))
        if conflicting_route(routes, POOL_NETWORKS + PAIR_NETWORKS + SINGLE_NETWORKS):
            return False
    return True


def inspect(address):
    if os.path.lexists(OWNER):
        try:
            if protocol_inventory(address):
                return protocol_status(address)
            if any(os.path.lexists(OWNER / filename) for filename in ("ike.pending", "protocol.pending")):
                return result("occupied", "Check the interrupted VPN setup before continuing.")
            if os.path.lexists(OWNER / "verified.json"):
                verified_instance(address)
                installed = result("installed", "The gateway created here is installed and its services are active.")
                try:
                    if not verified_native_siblings(address):
                        installed.update(method="ikev2", installedMethods=["ikev2"])
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                    # The IKEv2 owner can reconnect. Other protocol state could not be fully verified.
                    pass
                return installed
            if removed_pair_available(address):
                return result("removed", "The reviewed Double VPN was removed. Review a Single VPN protocol.")
            if os.path.lexists(OWNER / "protocol.removed.json"):
                marker = protocol_marker(address, "protocol.removed.json")
                if not os.path.lexists(SINGLE_STATE / marker["method"]) and not os.path.lexists(CONFIG):
                    return result("removed", "The browser-managed VPN was removed.")
            if os.path.lexists(OWNER / "removed.json") and not os.path.lexists(OWNER / "verified.json"):
                marker = json.loads(read_owned(OWNER / "removed.json", 4096))
                if (marker.get("format") == 1 and valid_address(marker.get("address"))
                        and address in (None, marker["address"])
                        and not any(os.path.lexists(path) for path in WEB_RESET_PATHS)
                        and not any(unit_states().values())):
                    return result("removed", "The browser-managed VPN was removed.")
            return result("occupied", "Setup is in progress, ended partway, or has changed. Inspect this server before any new installation.")
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            return result("occupied", "Setup is in progress, ended partway, or has changed. Inspect this server before any new installation.")
    try:
        if adoptable_protocols(address):
            return protocol_status(address)
        if guarded_fresh(allow_ssh_ban=True, allow_reinstall_review=True):
            return result("ready", "Preflight found a supported server with no conflicting services or VPN configuration.")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        pass
    return result("occupied", "The server has existing services, conflicting settings, or a fresh configuration could not be verified.")


def protocol_marker(address, filename="protocol.json"):
    marker = json.loads(read_owned(OWNER / filename, 4096))
    marker.setdefault("method", "xray")
    if (not valid_address(marker.get("address")) or address not in (None, marker["address"])
            or marker["method"] not in SINGLE_METHODS
            or any(not re.fullmatch(r"[a-f0-9]{32}", marker[field]) for field in ("job", "instance"))
            or not re.fullmatch(r"[a-f0-9]{64}", marker["bundle"])):
        raise GuardError("The VPN installation identity could not be verified.")
    return marker


def native_markers(address):
    markers = {}
    filenames = [("protocol.json", None), *((f"protocol.{method}.json", method) for method in SINGLE_METHODS)]
    for filename, expected in filenames:
        if not os.path.lexists(OWNER / filename):
            continue
        marker = protocol_marker(address, filename)
        method = marker["method"]
        if method in markers or expected not in (None, method):
            raise GuardError("The VPN installation identity could not be verified.")
        markers[method] = (filename, marker)
    return markers


def adoptable_protocols(address, excluded=()):
    """Match unmarked native recipes to their completed, root-owned install receipts."""
    if not address or os.path.lexists(PAIR_MANIFEST.parent):
        return {}
    if os.path.lexists(CONFIG) and ike_report(address, require_active=False) is None:
        pending = OWNER / "ike.pending"
        if not os.path.lexists(pending):
            return {}
        try:
            if json.loads(read_owned(pending, 4096)) != {"address": address, "additional": True}:
                return {}
        except (OSError, ValueError, TypeError):
            return {}
    candidates = {}
    for method in SINGLE_METHODS:
        state_file = SINGLE_STATE / method / "state.json"
        if method in excluded or not os.path.lexists(state_file):
            continue
        config = json.loads(read_owned(state_file, 262144))
        if (config.get("owner") == "rookstride-single-v1" and config.get("protocol") == method
                and config.get("server") == address and is_hex_id(config.get("instance"), 32)
                and config.get("access_mode", "profile") == "profile"
                and not config.get("pair_dns") and config.get("filtering")):
            candidates[method] = config["instance"]
    if not candidates:
        return {}
    jobs = SINGLE_STATE / "jobs"
    require_secure_directory(jobs)
    matches = {}
    for index, job_path in enumerate(jobs.iterdir()):
        if index >= 512:
            raise Conflict("The installation history needs a separate review.")
        if not is_hex_id(job_path.name, 32) or not os.path.lexists(job_path / "status.json"):
            continue
        job = json.loads(read_owned(job_path / "status.json", 65536))
        context = job.get("install_context")
        method = job.get("protocol")
        if method in candidates and job.get("state") == "complete" and job.get("job") == job_path.name and (
                isinstance(context, dict) and context.get("instance") == candidates[method]
                and is_hex_id(job.get("bundle"), 64) and context.get("source") == job["bundle"]):
            if method in matches:
                raise Conflict("The same VPN instance has more than one installation receipt.")
            matches[method] = {"address": address, "job": job_path.name, "method": method,
                               "instance": context["instance"], "bundle": job["bundle"]}
    return matches


def protocol_inventory(address):
    markers = native_markers(address)
    return {**markers, **{method: (None, marker) for method, marker in adoptable_protocols(address, markers).items()}}


def native_status(marker):
    method = marker["method"]
    job = json.loads(read_owned(SINGLE_STATE / "jobs" / marker["job"] / "status.json", 65536))
    if (job.get("protocol") != method or job.get("bundle") != marker["bundle"]
            or job.get("install_context", {}).get("instance") != marker["instance"]):
        raise GuardError("The VPN installation job changed.")
    if job["state"] in ("starting", "running"):
        if time.time() - job["updated"] <= 20 or subprocess.run(
            ["/usr/bin/systemctl", "is-active", "--quiet", "rookstride-single-install-" + marker["job"]],
            timeout=8, check=False,
        ).returncode == 0:
            stage = job.get("stage")
            report = {"state": "protocolRunning", "method": method, "job": marker["job"]}
            if type(stage) is int and 1 <= stage <= 6:
                report["installStage"] = stage
            return report
    if job["state"] == "complete":
        if not os.path.lexists(SINGLE_STATE / method / "state.json"):
            return {"state": "protocolFailed", "method": method, "job": marker["job"]}
        config = json.loads(read_owned(SINGLE_STATE / method / "state.json", 262144))
        if (config.get("owner") == "rookstride-single-v1" and config.get("protocol") == method
                and config.get("instance") == marker["instance"] and config.get("server") == marker["address"]):
            return {"state": "protocolInstalled", "method": method, "port": config["port"], "job": marker["job"]}
    return {"state": "protocolFailed", "method": method, "job": marker["job"]}


def ike_report(address, require_active=True):
    if not os.path.lexists(OWNER / "verified.json") or os.path.lexists(PAIR_MANIFEST.parent):
        return None
    try:
        verified_instance(address, require_active=require_active)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return None
    return {"state": "installed", "method": "ikev2"}


def protocol_status(address, method=None):
    reports = {name: native_status(marker) for name, (_, marker) in protocol_inventory(address).items()}
    if ike := ike_report(address):
        reports["ikev2"] = ike
    installed = [name for name, report in reports.items() if report["state"] in ("protocolInstalled", "installed")]
    if method is None:
        method = next((name for name, report in reports.items() if report["state"] == "protocolRunning"),
                      next(iter(installed or reports), None))
    if method not in reports:
        raise Conflict("This VPN protocol is no longer present.")
    return {**reports[method], "installedMethods": installed}


def verified_native_siblings(address):
    reports = {name: native_status(marker) for name, (_, marker) in protocol_inventory(address).items()}
    installed = {name: report for name, report in reports.items() if report["state"] == "protocolInstalled"}
    present = {name for name in SINGLE_METHODS if os.path.lexists(SINGLE_STATE / name)}
    if present != installed.keys() or any(report["state"] == "protocolRunning" for report in reports.values()):
        raise Conflict("An existing VPN protocol could not be verified.")
    if any(os.path.lexists(OWNER / name) for name in ("ike.pending", "protocol.pending")):
        raise Conflict("An interrupted VPN installation needs review.")
    return installed


def single_bundle(encoded):
    if not isinstance(encoded, str) or len(encoded) > MAX_REQUEST:
        raise GuardError("Unexpected single-server recipe archive.")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(encoded, validate=True))) as archive:
            content = archive.read(1024 * 1024 + 1)
        if len(content) > 1024 * 1024:
            raise GuardError("The single-server recipe archive is too large.")
        files = json.loads(content)
        if not isinstance(files, dict) or len(files) > 32:
            raise GuardError("Unexpected single-server recipe archive.")
        result = {}
        digest = hashlib.sha256()
        for name in sorted(files):
            if not re.fullmatch(r"(?:server/(?:ike_packages|reset)\.py|single/(?:Dockerfile\.(?:awg|openvpn)|[a-z][a-z0-9_-]*\.(?:py|sh|json)))", name):
                raise GuardError("Unexpected single-server recipe file.")
            data = base64.b64decode(files[name], validate=True)
            result[name] = data
            digest.update(name.encode() + b"\0" + data + b"\0")
        if digest.hexdigest() == SINGLE_BUNDLE_DIGEST:
            return result
    except (OSError, EOFError, ValueError, TypeError):
        pass
    raise GuardError("The single-server bundle does not match the reviewed recipe.")


def runtime_members(asset):
    return ((name, asset[size], asset[digest]) for name, (size, digest) in RUNTIME_FILES.items())


def runtime_ready(root, asset):
    if not os.path.lexists(root):
        return False
    require_secure_directory(root)
    target = root / asset["sha256"]
    if not os.path.lexists(target):
        return False
    require_secure_directory(target)
    if {path.name for path in target.iterdir()} != RUNTIME_FILES.keys():
        raise GuardError("The installed VPN runtime contains unexpected files.")
    for name, size, digest in runtime_members(asset):
        actual = hashlib.sha256()
        with owned_file(target / name, size) as source:
            if name == "rook-routes" and not os.fstat(source.fileno()).st_mode & stat.S_IXUSR:
                raise GuardError("The installed VPN runtime permissions have changed.")
            count = 0
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                actual.update(chunk)
                count += len(chunk)
        if count != size or actual.hexdigest() != digest:
            raise GuardError("The installed VPN runtime could not be verified.")
    return True


def copy_runtime_file(source, destination, size, digest, limit, mode):
    if type(size) is not int or not 0 < size <= limit:
        raise GuardError("The VPN runtime size is unexpected.")
    actual = hashlib.sha256()
    with destination.open("xb") as output:
        remaining = size
        while remaining:
            piece = source.read(min(remaining, 1024 * 1024))
            if not piece:
                raise GuardError("The VPN runtime transfer ended early.")
            output.write(piece)
            actual.update(piece)
            remaining -= len(piece)
        if source.read(1) or actual.hexdigest() != digest:
            raise GuardError("The VPN runtime does not match the reviewed archive.")
        output.flush()
        os.fsync(output.fileno())
    destination.chmod(mode)


def install_route_runtime(root, asset, stream):
    require_secure_directory(root.parent)
    with tempfile.TemporaryDirectory(prefix=".rookstride-routes-", dir=root.parent) as tmp:
        stage = Path(tmp)
        archive_path = stage / "runtime.tar.gz"
        copy_runtime_file(stream, archive_path, asset["archive_bytes"],
                          asset["archive_sha256"], MAX_RUNTIME_ARCHIVE, 0o600)
        prepared = stage / "runtime"
        prepared.mkdir(mode=0o700)
        with tarfile.open(archive_path, mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) != len(RUNTIME_FILES) or {item.name for item in members} != RUNTIME_FILES.keys():
                raise GuardError("The VPN runtime archive has unexpected entries.")
            for name, size, digest in runtime_members(asset):
                member = archive.getmember(name)
                if not member.isfile() or member.size != size:
                    raise GuardError("The VPN runtime component has an unexpected format.")
                with archive.extractfile(member) as source:
                    copy_runtime_file(source, prepared / name, size, digest, MAX_RUNTIME_COMPONENT, 0o700)
        if runtime_ready(root, asset):
            return
        root.mkdir(mode=0o700, exist_ok=True)
        require_secure_directory(root)
        prepared.rename(root / asset["sha256"])


def manage_protocol(req, stream=None):
    action, address = req["action"], req["address"]
    files = single_bundle(req["files"])
    login = req.get("login")
    if login is not None and (not isinstance(login, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", login)):
        raise GuardError("Invalid VPN login.")
    with exclusive_install(), tempfile.TemporaryDirectory(prefix="rookstride-web-protocol-", dir="/run") as tmp:
        tree = Path(tmp)
        stage_files(tree, files)
        path = str(tree / "single")
        sys.path.insert(0, path)
        try:
            import run as single
            if single.runtime.ROOT.is_symlink() or single.runtime.STATE.is_symlink():
                raise GuardError("Unexpected single-server data link.")
            fd = os.open(single.SINGLE_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            with os.fdopen(fd, "rb+") as lock:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022 or info.st_nlink != 1:
                    raise GuardError("The single-server lock has unexpected ownership.")
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return single_action(single, req, action, address, login, stream)
        finally:
            sys.path.remove(path)


def single_action(single, req, action, address, login, stream=None):
    if action in ("protocolReview", "protocolApply"):
        method = req.get("method", "xray")
        if method not in SINGLE_METHODS or method not in single.model.PROTOCOLS:
            raise GuardError("Unsupported VPN method.")
        ready = inspect(address)["state"]
        additional = req.get("additional") is True
        previous = os.path.lexists(OWNER / "protocol.removed.json") or (
            ready == "removed" and removed_pair_available(address))
        existing = {protocol for protocol in single.model.PROTOCOLS if os.path.lexists(SINGLE_STATE / protocol)}
        retry_marker = None
        if os.path.lexists("/etc/rookstride-pair"):
            raise Conflict("The server changed. Inspect it before choosing another protocol.")
        if additional:
            known = verified_native_siblings(address)
            ike = ike_report(address)
            if (ready not in ("installed", "protocolInstalled") or not (known or ike) or method in existing
                    or (os.path.lexists(CONFIG) and not ike)):
                raise Conflict("The existing VPN protocols could not be verified for an addition.")
            markers = native_markers(address)
            if method in markers:
                filename, marker = markers[method]
                if native_status(marker)["state"] != "protocolFailed":
                    raise Conflict("The VPN installation is already present.")
                retry_marker = filename
            if known:
                shared_filter = single.filtering.load()["instance"]
                if any(single.runtime.load(name).get("filtering") != shared_filter for name in known):
                    raise Conflict("The current native protocols do not share a verified DNS filter.")
        elif ready not in ("ready", "removed") or existing:
            raise Conflict("The server changed. Inspect it before choosing another protocol.")
        elif not previous:
            if os.path.lexists("/opt/rookstride-single"):
                raise Conflict("The server changed. Inspect it before choosing another protocol.")
            if os.path.lexists(SINGLE_STATE):
                # An owned pair reset can leave this directory empty.
                require_secure_directory(SINGLE_STATE)
                if next(SINGLE_STATE.iterdir(), None) is not None:
                    raise Conflict("The server changed. Inspect it before choosing another protocol.")
        import routes
        architecture = req.get("runtimeArchitecture")
        runtime = {}
        if method in routes.PROTOCOLS:
            try:
                machine = platform.machine()
                asset = json.loads(routes.PINS.read_text())["assets"][machine]
                ready_for_method = runtime_ready(routes.WORKER, asset)
                if not ready_for_method and action == "protocolReview":
                    runtime["runtimeArchitecture"] = machine
                elif not ready_for_method and not architecture:
                    return {"state": "runtimeUnavailable"}
            except (OSError, ValueError, KeyError):
                return {"state": "runtimeUnavailable"}
        elif architecture:
            raise GuardError("This method does not accept a VPN runtime.")
        ssh = os.environ.get("SSH_CONNECTION", "").split()
        if len(ssh) != 4 or not ssh[3].isdigit():
            raise GuardError("Could not verify the SSH port.")
        request = {"action": "plan", "protocol": method, "server": address, "login": login, "sshPort": int(ssh[3])}
        if action == "protocolReview":
            return {"port": single.action(request)["port"], **runtime}
        if type(req["port"]) is not int or not 1 <= req["port"] <= 65535:
            raise GuardError("Invalid reviewed VPN port.")
        # Recheck the reviewed listener before recording a pending operation.
        single.action({**request, "port": req["port"]})
        if architecture:
            if architecture != machine or stream is None:
                raise GuardError("The VPN runtime does not match the target architecture.")
            try:
                install_route_runtime(routes.WORKER, asset, stream)
            except (OSError, ValueError, tarfile.TarError):
                return {"state": "runtimeUnavailable"}
        if ready == "ready":
            invalidate_unstarted_reinstall_review()
        OWNER.mkdir(mode=0o700, exist_ok=ready == "removed" or additional)
        pending = OWNER / "protocol.pending"
        with pending.open("x", encoding="utf-8") as handle:
            context = {"schema": 1, "owner": str(uuid.uuid4()), "task": uuid.uuid4().hex}
            json.dump(context, handle)
            handle.flush()
            os.fsync(handle.fileno())
        job = single.action({**request, "action": "start", "port": req["port"], "install_context": context})
        marker = {"address": address, "job": job["job"], "bundle": job["bundle"],
                  "instance": job["install_context"]["instance"], "method": method}
        with (OWNER / "protocol.tmp").open("x", encoding="utf-8") as handle:
            json.dump(marker, handle)
            handle.flush()
            os.fsync(handle.fileno())
        filename = retry_marker or (f"protocol.{method}.json" if additional else "protocol.json")
        (OWNER / "protocol.tmp").replace(OWNER / filename)
        pending.unlink()
        return {"state": "protocolRunning", "method": method, "job": job["job"]}
    status = protocol_status(address, req.get("method"))
    if status["state"] != "protocolInstalled":
        raise Conflict("The VPN installation has not completed.")
    method = status["method"]
    request = {"protocol": method, "login": login}
    if action == "protocolRemoveReview":
        return {"token": single.action({**request, "action": "reset-plan"})["token"]}
    if action == "protocolRemoveApply":
        filename, marker = protocol_inventory(address)[method]
        removed = single.action({**request, "action": "reset-apply", "token": req["token"], "confirmation": req["confirmation"]})
        still_active = single.model.proxy_protocol(method) and subprocess.run(
            ["/usr/bin/systemctl", "is-active", "--quiet", "rookstride-single-" + method],
            timeout=8, check=False,
        ).returncode == 0
        if removed.get("reset") is not True or os.path.lexists(SINGLE_STATE / method) or still_active:
            raise GuardError("VPN removal could not be verified.")
        removed_path = OWNER / "protocol.removed.json"
        if filename:
            (OWNER / filename).replace(removed_path)
        else:
            OWNER.mkdir(mode=0o700, exist_ok=True)
            require_secure_directory(OWNER)
            with (OWNER / "protocol.removed.tmp").open("x", encoding="utf-8") as handle:
                json.dump(marker, handle)
            (OWNER / "protocol.removed.tmp").replace(removed_path)
        for sibling, (sibling_file, sibling_marker) in native_markers(address).items():
            if native_status(sibling_marker)["state"] == "protocolFailed" and not os.path.lexists(SINGLE_STATE / sibling):
                (OWNER / sibling_file).unlink()
        if protocol_inventory(address) or ike_report(address):
            return protocol_status(address)
        if os.path.lexists(CONFIG):
            raise Conflict("The remaining IKEv2 configuration could not be verified.")
        return {"state": "removed"}
    if action == "protocolProfile":
        profile = single.action({**request, "action": "profile"})
        return {"configuration": profile["content"], "method": profile["format"], "port": status["port"]}
    if action == "protocolFilter":
        browser_xhttp = method == "xhttp" and method in native_markers(address)
        return protocol_filter(single, method, req, browser_xhttp=browser_xhttp)
    if action == "protocolUsage":
        return protocol_usage(single, method, req.get("byAccount") is True)
    roster = protocol_roster(method)
    if action in ("protocolGrant", "protocolRevoke", "protocolEditLabel"):
        if req["revision"] != roster["revision"]:
            raise Conflict("The VPN accounts changed. Refresh the list.")
        if login == roster["owner"] and action == "protocolRevoke":
            raise Conflict("The VPN owner cannot be revoked.")
        if action == "protocolGrant" and len(roster["users"]) >= 256:
            raise GuardError("The VPN account list is full.")
        if action == "protocolEditLabel":
            if login not in roster["users"] or req.get("field") not in ("person", "device"):
                raise Conflict("That VPN account or label is unavailable.")
            single.action({**request, "action": "edit-user", req["field"]: req["value"]})
            return protocol_roster(method)
        single.action({**request, "action": "add-user" if action == "protocolGrant" else "remove-user"})
        return protocol_roster(method)
    return roster


def protocol_roster(method):
    raw = read_owned(SINGLE_STATE / method / "state.json", 262144)
    config = json.loads(raw)
    enabled = [user for user in config["users"] if user.get("enabled", True)]
    created_at = {
        user["login"]: user["created"] for user in enabled
        if type(user.get("created")) is int and 0 < user["created"] <= 253402300799
    }
    return {"owner": config["initialLogin"], "users": sorted(user["login"] for user in enabled),
            "revision": hashlib.sha256(raw).hexdigest(), **account_labels(enabled), **({"createdAt": created_at} if created_at else {})}


def account_labels(users):
    labels = {user["login"]: {key: user[key] for key in ("person", "device") if user.get(key)}
              for user in users if user.get("person") or user.get("device")}
    return {"labels": labels} if labels else {}


def web_counter(value):
    return type(value) is int and 0 <= value <= (1 << 53) - 1


def repair_xhttp_dns(single, state, dns):
    runtime = single.runtime
    single.ensure_idle()
    runtime.user_updates.ensure_no_runtime_update()
    if state.get("pending_user_update") or not single.filtering.ready():
        raise Conflict("Verify the VPN accounts and private DNS before updating XHTTP DNS.")

    path = runtime.directory("xhttp") / "runtime" / "server.json"
    original = read_owned(path, 262144).decode()
    current = json.loads(original)
    updated = {**state, "dns_transport": single.model.DIRECT_DNS}
    candidate = single.model.xray_server(updated, dns)
    # Accept a matching legacy config or a previous attempt interrupted before saving state.
    if current not in (single.model.xray_server(state, dns), candidate):
        raise Conflict("The running XHTTP configuration changed. Review it before updating DNS.")
    binary = runtime.ROOT / "bin" / "xray"
    service = "rookstride-single-xhttp"
    with tempfile.TemporaryDirectory(prefix="dns-update-", dir=path.parent) as tmp:
        proposed = Path(tmp) / "server.json"
        runtime.atomic(proposed, json.dumps(candidate))
        runtime.command([str(binary), "run", "-test", "-config", str(proposed)], timeout=10)
        runtime.command(["systemctl", "is-active", "--quiet", service], timeout=8)
        os.replace(proposed, path)
        try:
            runtime.command(["systemctl", "restart", service], timeout=15)
            if not runtime.reality_session_ready(updated):
                raise ValueError("XHTTP connection check failed after the DNS update.")
            runtime.save(updated)
        except (OSError, ValueError, subprocess.SubprocessError):
            runtime.atomic(path, original)
            runtime.command(["systemctl", "restart", service], timeout=15)
            raise
    return updated


def protocol_filter(single, method, req, browser_xhttp=False):
    filtering = single.filtering
    state = single.runtime.load(method)
    if state.get("pair_dns") or not state.get("filtering"):
        raise Conflict("The private DNS filter no longer matches this VPN.")
    dns = filtering.load()
    if dns["instance"] != state["filtering"]:
        raise Conflict("The private DNS filter no longer matches this VPN.")
    if "repairDns" in req:
        if not browser_xhttp or req["repairDns"] is not True:
            raise GuardError("XHTTP DNS updates require an owned browser installation.")
        if state.get("dns_transport") != single.model.DIRECT_DNS:
            state = repair_xhttp_dns(single, state, dns)
    update = {}
    if "level" in req:
        level = req["level"]
        if not isinstance(level, str) or level not in filtering.FILTERS:
            raise GuardError("Choose a supported DNS filtering preset.")
        update["level"] = level
    if "enabled" in req:
        if type(req["enabled"]) is not bool:
            raise GuardError("Choose whether DNS filtering is enabled.")
        update["enabled"] = req["enabled"]

    if update:
        report = single.action({"action": "adguard", "protocol": method, **update})
        queries, blocked = report.get("queries"), report.get("blocked")
    else:
        # Inspection is read-only. The native adguard action enrolls the
        # current installer helper before it delegates to the filter.
        stats = filtering.api("stats")
        queries, blocked = stats.get("num_dns_queries"), stats.get("num_blocked_filtering")
    # Verify by the reviewed list URL. Custom filters may share a display name.
    loaded = filtering.api("filtering/status")["filters"]
    enabled_urls = {row["url"] for row in loaded
                    if row.get("enabled") is True and web_counter(row.get("rules_count"))
                    and row["rules_count"] > 0}
    presets = [name for name, (_label, url) in filtering.FILTERS.items() if url in enabled_urls]
    protection = filtering.api("dns_info").get("protection_enabled")
    if (type(protection) is not bool or ("enabled" in update and protection is not update["enabled"])
            or ("level" in update and update["level"] not in presets)
            or not all(web_counter(value) for value in (queries, blocked))):
        raise Conflict("The DNS filter settings could not be verified.")
    result = {"presets": presets, "queries": queries, "blocked": blocked,
              "protectionEnabled": protection}
    if browser_xhttp:
        result["dnsRepairNeeded"] = state.get("dns_transport") != single.model.DIRECT_DNS
    return result


def account_counters(rows, logins):
    counters = {}
    for row in rows:
        login = row.get("user")
        if login not in logins:
            continue
        account = counters.setdefault(login, {"login": login, "upload": 0, "download": 0})
        for key in ("upload", "download"):
            value = row[key]
            if not web_counter(value) or not web_counter(account[key] + value):
                raise ValueError("Invalid account counter")
            account[key] += value
    return [counters[login] for login in sorted(counters)]


def protocol_usage(single, method, by_account=False):
    kind, scope = {
        "awg": ("handshake", "interface"),
        "openvpn": ("sessions", "active-sessions"),
        "xray": ("traffic", "daemon"),
        "xhttp": ("traffic", "daemon"),
    }.get(method, ("sessions", "daemon"))
    unavailable = {"available": False}
    try:
        report = single.action({"action": "status", "protocol": method})
        if (not isinstance(report, dict) or report.get("protocol") != method
                or report.get("statistics_kind") != kind
                or report.get("running") is not True or report.get("monitoring_available") is not True):
            return unavailable
        rows = report.get("connections")
        if not isinstance(rows, list) or len(rows) > 256:
            return unavailable
        profiles = None if kind == "traffic" else report.get("recent_peers")
        if kind != "traffic" and (not web_counter(profiles) or profiles > len(rows)):
            return unavailable
        totals = {}
        for key in ("upload", "download"):
            counters = [row[key] for row in rows]
            if not all(web_counter(value) for value in counters):
                return unavailable
            totals[key] = sum(counters)
            if not web_counter(totals[key]):
                return unavailable
        accounts = {}
        if by_account:
            accounts["accounts"] = account_counters(rows, set(protocol_roster(method)["users"]))
        return {"available": True, "kind": kind, "scope": scope, "profiles": profiles, **totals, **accounts}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return unavailable


def inspect_pair_node():
    machine = read_owned(Path("/etc/machine-id"), 64).strip()
    if not re.fullmatch(rb"[a-f0-9]{32}", machine) or machine == b"0" * 32:
        raise GuardError("The server identity could not be confirmed.")
    try:
        ready = guarded_fresh(POOL_NETWORKS + PAIR_NETWORKS)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        ready = False
    return {"state": "ready" if ready else "occupied", "machine": hashlib.sha256(machine).hexdigest()}


@contextlib.contextmanager
def management_lock(path):
    require_secure_directory(path.parent)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb+") as lock:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022 or info.st_nlink != 1:
            raise GuardError("The gateway management lock has unexpected ownership.")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise GuardError("Another gateway operation is running.") from None
        yield


@contextlib.contextmanager
def exclusive_install(check_reinstall=True):
    with management_lock(LOCK):
        if check_reinstall:
            reinstall = resume_reinstall()
            if reinstall and reinstall["state"] in ("preparing", "rebooting"):
                raise Conflict("An Ubuntu reinstall is already in progress.")
        yield


@contextlib.contextmanager
def exclusive_pair_reinstall():
    # Match the lock order used by the native pair lifecycle helper.
    with exclusive_install(), management_lock(PAIR_LOCKS[0]), management_lock(PAIR_LOCKS[1]):
        yield


def run_recipe(script, env, timeout):
    # Ubuntu mounts /run noexec. The system interpreter can read the reviewed
    # source in private temporary storage without changing mount protections.
    proc = subprocess.Popen(["/bin/bash", str(script)], cwd="/", env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    try:
        return proc.wait(timeout=timeout)
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        raise


def guarded_ike_reuse(address, native_methods=None):
    # A reviewed removal may leave installed packages, Docker and the shared
    # native filter. Verify the IKE-specific footprint without deleting those.
    for directory in WRITABLE_PARENTS:
        require_secure_directory(directory)
    if os.path.lexists(OWNER):
        require_secure_directory(OWNER)
    if any(os.path.lexists(path) for path in WEB_RESET_PATHS | {
        "/etc/rookstride-pair", "/opt/rookstride-pair", "/var/lib/rookstride-pair",
    }) or (native_methods is None and any(os.path.lexists(SINGLE_STATE / method) for method in SINGLE_METHODS)):
        return False
    for folder in ("/etc/ipsec.d", "/etc/ipsec.d/certs", "/etc/ipsec.d/cacerts",
                   "/etc/ipsec.d/private", "/etc/unbound", "/etc/unbound/unbound.conf.d"):
        if os.path.lexists(folder):
            require_secure_directory(folder)
    resolver = Path("/etc/unbound")
    configs = list((resolver / "unbound.conf.d").glob("*.conf"))
    main_config = resolver / "unbound.conf"
    if os.path.lexists(main_config):
        configs.append(main_config)
    if configs:
        conffiles = run(["/usr/bin/dpkg-query", "-W", "-f=${Conffiles}", "unbound"])
        defaults = dict(re.findall(r"^\s*(/\S+)\s+([a-f0-9]{32})(?:\s|$)", conffiles, re.M))
        if any(hashlib.md5(read_owned(path, 65536)).hexdigest() != defaults.get(str(path))
               for path in configs):
            return False
    lookup = subprocess.run(["/usr/bin/getent", "passwd", "adguard"], env=SAFE_ENV,
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12)
    if lookup.returncode != 2:
        if lookup.returncode or not os.path.lexists(OWNER / "removed.json"):
            return False
        account = lookup.stdout.strip().split(":")
        receipt = json.loads(read_owned(OWNER / "removed.json", 4096))
        if (len(account) != 7 or account[0] != "adguard" or not account[2].isdigit() or int(account[2]) == 0
                or account[-2:] != ["/var/lib/AdGuardHome", "/usr/sbin/nologin"]
                or not isinstance(receipt, dict) or receipt.get("format") != 1
                or receipt.get("address") != address):
            return False
    private_dns = set()
    filter_record = Path("/var/lib/rookstride-filter/state.json")
    if os.path.lexists(filter_record):
        owned_filter = json.loads(read_owned(filter_record, 4096))
        if (not isinstance(owned_filter, dict) or owned_filter.get("owner") != "rookstride-native-filter-v1"
                or owned_filter.get("address") not in {"10.253.0.1", "10.255.253.1", "172.31.255.254", "192.168.254.254"}
                or not all(type(owned_filter.get(key)) is int and low <= owned_filter[key] <= high
                           for key, low, high in (("api_port", 3001, 3099), ("dns_port", 5354, 5399)))):
            return False
        private_dns = {("tcp", "127.0.0.1", str(owned_filter["api_port"]))}
        private_dns.update((protocol, owned_filter["address"], str(owned_filter["dns_port"]))
                           for protocol in ("tcp", "udp"))
    native_listeners = None
    permitted_units = {"rookstride-filter.service", "rookstride-filter-network.service"} if private_dns else set()
    if native_methods is not None:
        if not native_methods or not private_dns or not is_hex_id(owned_filter.get("instance"), 32):
            return False
        native_listeners = {}
        for method, report in native_methods.items():
            config = json.loads(read_owned(SINGLE_STATE / method / "state.json", 262144))
            if (config.get("filtering") != owned_filter["instance"] or config.get("pair_dns")
                    or config.get("access_mode", "profile") != "profile" or type(report["port"]) is not int
                    or not 1 <= report["port"] <= 65535):
                return False
            transport = "udp" if method in {"awg", "hysteria2"} else "tcp"
            owners = {
                "awg": {"docker-proxy"}, "openvpn": {"docker-proxy"},
                "xray": {"xray"}, "xhttp": {"xray"},
                "trusttunnel": {"trusttunnel_end", "trusttunnel_endpoint"},
            }.get(method, {"rook-routes"})
            native_listeners[(transport, str(report["port"]))] = owners
            permitted_units.update(f"rookstride-single-{method}{suffix}.service" for suffix in ("", "-endpoint", "-certificate"))
    units = run(["/usr/bin/systemctl", "list-units", "--type=service", "--state=active",
                 "--no-legend", "--no-pager", "--plain"])
    for line in units.splitlines():
        names = line.split()
        if not names:
            continue
        name = names[0]
        if re.match(r"^(?:strongswan|ipsec|openvpn|wg-quick|adguardhome|unbound|xray|sing-box|tailscaled|zerotier|rookstride)[@.\-]",
                    name, re.I):
            if name not in permitted_units:
                return False
    ssh = os.environ.get("SSH_CONNECTION", "").split()
    if len(ssh) != 4 or not ssh[3].isdigit() or reserved_socket_or_application(
        run(["/usr/bin/ss", "-H", "-lntup"]), ssh[3], private_dns, native_listeners
    ):
        return False
    for family in ("-4", "-6"):
        if conflicting_route(json.loads(run(["/usr/sbin/ip", "-j", family, "route", "show", "table", "all"]))):
            return False
    for command in ("iptables-save", "ip6tables-save"):
        tool = shutil.which(command, path=SAFE_ENV["PATH"])
        if tool and re.search(r"^:SINGLEVPN_", run([tool]), re.M):
            return False
    return True


def ike_addition_ready(address):
    try:
        return guarded_ike_reuse(address, verified_native_siblings(address))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return False


def install(req):
    files = bundle(req["files"])
    login, password = req["login"], req["vpnPassword"]
    if (not isinstance(login, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", login)
            or not isinstance(password, str) or not password or len(password.encode("utf-8")) > 127
            or any(ord(c) < 32 or 127 <= ord(c) <= 159 or ord(c) in (0x2028, 0x2029) for c in password)):
        raise GuardError("The VPN account details are invalid.")
    with exclusive_install():
        additional = req.get("additional") is True
        status = inspect(req["address"])
        if additional:
            if status["state"] != "protocolInstalled" or not ike_addition_ready(req["address"]):
                return result("occupied", "The IKEv2 listener, DNS or gateway ownership check did not pass.")
        elif status["state"] == "installed":
            return result("occupied", "An existing verified gateway is already here. Reconnect to use its original profile.")
        elif status["state"] == "removed":
            try:
                reusable = guarded_ike_reuse(req["address"])
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                reusable = False
            if not reusable:
                return result("occupied", "Managed removal was verified, but the IKEv2 installer found a conflicting service or configuration.")
        elif status["state"] != "ready":
            return status
        if status["state"] == "ready":
            invalidate_unstarted_reinstall_review()
        # The private directory is also a durable interruption marker. No automated retry or cleanup of gateway state.
        OWNER.mkdir(mode=0o700, exist_ok=additional or status["state"] == "removed")
        pending = OWNER / "ike.pending"
        with pending.open("xb") as handle:
            if additional:
                handle.write(json.dumps({"address": req["address"], "additional": True}).encode())
                handle.flush()
            os.fsync(handle.fileno())
        with tempfile.TemporaryDirectory(prefix="rookstride-web-", dir="/run") as tmp:
            tree = Path(tmp)
            stage_files(tree, files)
            secret = tree / "initial.password"
            with secret.open("xb") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(password.encode("utf-8") + b"\n")
            env = {**SAFE_ENV, "SERVER_ID": req["address"], "VPN_USER": login, "VPN_PASSWORD_FILE": str(secret),
                   "ROOKSTRIDE_VERIFY_SEPARATELY": "YES", "ROOKSTRIDE_REQUIRE_SESSION_CONTROL": "YES"}
            try:
                code = run_recipe(tree / "gateway/scripts/install.sh", env, 3000)
            finally:
                secret.unlink(missing_ok=True)
            if code:
                raise RecipeFailure("installation")
            if run_recipe(tree / "gateway/scripts/verify.sh", SAFE_ENV, 600) or not session_control_ready():
                raise RecipeFailure("verification")
        marker = {"format": 1, "address": req["address"], "login": login, "uuid": str(uuid.uuid4()),
                  "caDigest": hashlib.sha256(ca_der()).hexdigest(),
                  "configDigest": hashlib.sha256(read_owned(CONFIG, 65536)).hexdigest()}
        if not healthy_units():
            raise GuardError("Gateway services could not be confirmed. Existing changes were retained.")
        staging = OWNER / "verified.tmp"
        with staging.open("x", encoding="utf8") as handle:
            json.dump(marker, handle)
            handle.flush()
            os.fsync(handle.fileno())
        staging.replace(OWNER / "verified.json")
        pending.unlink()
        if additional:
            return protocol_status(req["address"], "ikev2")
        return result("installed", "Server-side VPN, DNS and ad filtering checks passed.")


def client_profile(address, login, marker, ca):
    identity = marker["uuid"] if login == marker["login"] else str(uuid.uuid5(uuid.UUID(marker["uuid"]), login))
    return {"profile": {"uuid": identity, "name": "Rookstride VPN · " + login, "type": "ikev2-eap",
                        "remote": {"addr": address, "id": address, "cert": base64.b64encode(ca).decode("ascii")},
                        "local": {"eap_id": login},
                        "split-tunneling": {"block-ipv4": True, "block-ipv6": True}}}


def guest_inventory(admin, owner):
    with owned_file(admin.SECRETS, 256 * 1024, private=True) as secrets:
        info = os.fstat(secrets.fileno())
        # The revision exposes no password hash. The canonical writer atomically
        # replaces this file, so removing and recreating the same login needs a new review.
        metadata = [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    if os.path.lexists(admin.STATE):
        require_secure_directory(admin.STATE)
    if os.path.lexists(admin.STATE / "users.json"):
        with owned_file(admin.STATE / "users.json", 512 * 1024, private=True):
            pass
    inventory = admin.user_inventory()
    names = sorted(admin.username(user["login"]) for user in inventory)
    if owner not in names or len(set(names)) != len(names):
        raise Conflict("The original account list has changed. Review this server.")
    if len(names) > 257:
        raise GuardError("This account list is too large for the browser workspace.")
    result = {"owner": owner, "guests": [name for name in names if name != owner]}
    result.update(account_labels(inventory))
    result["revision"] = hashlib.sha256(json.dumps([metadata, names, result.get("labels", {})], sort_keys=True).encode()).hexdigest()
    return result


def single_device_password(admin, login):
    if os.path.lexists("/usr/local/sbin/rookstride-admin"):
        return admin.device_password(login, None)
    # A verified browser-only installation has a web owner marker instead of
    # Android's enrolled administrator wrapper. Accept the same literal EAP format.
    network = read_owned(Path("/etc/single-vps-vpn/network.env"), 8192)
    if b"PAIR_EXIT=YES" in network.splitlines() or os.path.lexists("/etc/twohop-vpn"):
        raise Conflict("Export this device profile from its VPN entry.")
    password = None
    literal = re.compile(r'\s*' + re.escape(login) + r'\s+:\s+EAP\s+"(?:[^"\\]|\\["\\])*"\s*(?:#.*)?')
    with owned_file(admin.SECRETS, 256 * 1024, private=True) as stream:
        for raw in stream:
            line = raw.decode("utf-8").rstrip("\n")
            try:
                fields = shlex.split(line, comments=True)
            except ValueError:
                continue
            if fields[:3] != [login, ":", "EAP"]:
                continue
            if password is not None or len(fields) != 4 or not literal.fullmatch(line):
                return None
            try:
                password = admin.vpn_password(fields[3])
            except ValueError:
                return None
    return password


def guest_action(admin, guard, req, marker, ca):
    owner = marker["login"]
    before = guest_inventory(admin, owner)
    action = req["action"]
    if action == "guests":
        return before
    try:
        login = admin.username(req.get("login", owner))
    except ValueError:
        raise GuardError("Use a VPN login of 1–64 letters, numbers, dots, hyphens, underscores or @.") from None
    if action == "profile":
        if login != owner and login not in before["guests"]:
            raise Conflict("That VPN account is no longer present.")
        result = client_profile(req["address"], login, marker, ca)
        if req.get("includeVpnPassword") is True and req.get("login") == login:
            password = single_device_password(admin, login)
            if password is not None:
                result["profile"]["local"]["shared_secret"] = password
        return result
    if before["revision"] != req["revision"]:
        raise Conflict("The guest list changed. Refresh it and review the change again.")
    if action == "editLabel":
        if (login != owner and login not in before["guests"]) or req.get("field") not in ("person", "device"):
            raise Conflict("That VPN account or label is unavailable.")
        guard.require_idle()
        admin.edit_user({"login": login, req["field"]: req["value"]})
        return guest_inventory(admin, owner)
    if login == owner:
        raise Conflict("The server owner’s VPN account is protected.")
    if action in ("grant", "rotate"):
        if action == "grant" and login in before["guests"]:
            raise Conflict("That guest already has VPN access.")
        if action == "rotate" and login not in before["guests"]:
            raise Conflict("That guest has no access to change.")
        if action == "grant" and len(before["guests"]) >= 256:
            raise GuardError("The browser workspace supports up to 256 guests.")
        try:
            admin.vpn_password(req["vpnPassword"])
        except (TypeError, ValueError):
            raise GuardError("Use a printable VPN password of up to 127 UTF-8 bytes.") from None
        update = {"login": login, "password": req["vpnPassword"], "replace": action == "rotate"}
    else:
        if login not in before["guests"]:
            raise Conflict("That guest has no access to remove.")
        update = {"login": login}
    guard.require_idle()
    changed = admin.update_user(update, remove=action == "revoke")
    after = guest_inventory(admin, owner)
    if (login in after["guests"]) != (action != "revoke") or before["revision"] == after["revision"]:
        raise Conflict("The change could not be confirmed. Refresh the guest list.")
    if changed.get("warning"):
        after["activeSessionsUncertain"] = True
    return after


def manage_filter(admin, guard, req):
    with owned_file(Path("/root/single-vps-vpn/adguard-login.txt"), 4096, private=True) as handle:
        fields = dict(line.split(": ", 1) for line in handle.read().decode("utf-8").splitlines() if ": " in line)
    if fields.get("Dashboard") != "http://10.254.0.1:3000":
        raise GuardError("The managed DNS dashboard does not match this gateway.")
    level = req.get("level")
    if level is not None:
        if not isinstance(level, str) or level not in admin.FILTERS:
            raise GuardError("Choose a supported DNS filtering preset.")
        guard.require_idle()
    report = admin.adguard({"level": level} if level else {})
    enabled = {row.get("name") for row in report["filters"] if row.get("enabled") is True and row.get("rules", 0) > 0}
    presets = [preset for preset, (name, _url) in admin.FILTERS.items() if name in enabled]
    if level and level not in presets:
        raise Conflict("The selected filter could not be verified.")
    return {"presets": presets, "queries": report["queries"], "blocked": report["blocked"]}


def monthly_ike_usage(state, logins):
    month = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")
    path = state / "usage.db"
    try:
        with owned_file(path, 256 * 1024 * 1024), contextlib.closing(
            sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)
        ) as ledger:
            # Match the Android ledger's UTC calendar month and include offline accounts.
            totals = ledger.execute(
                "SELECT user,SUM(upload),SUM(download) FROM daily WHERE day LIKE ? GROUP BY user LIMIT 10001",
                (month + "-%",),
            ).fetchall()
            if len(totals) > 10000:
                return None
            return {"month": month, "accounts": account_counters(
                ({"user": user, "upload": upload, "download": download} for user, upload, download in totals),
                logins,
            )}
    except (OSError, ValueError, TypeError, sqlite3.Error):
        return None


def live_ike_usage(admin, logins=None):
    try:
        active = [session for session in admin.connections(admin.sessions())
                  if session["state"] == "ESTABLISHED" and session["children"]]
        report = {"available": True, "sessions": len(active),
                  "upload": sum(session["upload"] for session in active),
                  "download": sum(session["download"] for session in active)}
        if logins is not None:
            report["accounts"] = account_counters(active, logins)
        return report
    except (OSError, ValueError, RuntimeError, TypeError, KeyError):
        return {"available": False}


def history_recording():
    # A hosted owner may toggle the existing Rookstride accounting service.
    # An unrelated unit or a local override requires its own operator review.
    unit = Path("/etc/systemd/system/rookstride-stats.service")
    try:
        if hashlib.sha256(read_owned(unit, 8192)).hexdigest() != "7fd1e61d3d2396117ac7c7b1c99c4b47bfa79fc4a0e17560d196589bc453a858":
            return None
        values = dict(row.split("=", 1) for row in run([
            "/usr/bin/systemctl", "show", "rookstride-stats.service", "-p", "LoadState",
            "-p", "FragmentPath", "-p", "DropInPaths", "-p", "UnitFileState", "-p", "ActiveState",
        ]).splitlines())
        if values.get("LoadState") != "loaded" or values.get("FragmentPath") != str(unit) or values.get("DropInPaths"):
            return None
        status = (values.get("UnitFileState"), values.get("ActiveState"))
        return {("enabled", "active"): True, ("disabled", "inactive"): False}.get(status)
    except (OSError, ValueError, GuardError, subprocess.SubprocessError):
        return None


def daemon_generation(connection):
    pid, _uid, _gid = struct.unpack("3i", connection.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    start = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19]
    return (Path("/proc/sys/kernel/random/boot_id").read_text().strip(), pid, start)


def current_ike_sessions(admin, connection, logins):
    generation = daemon_generation(connection)
    sessions = admin.connections(connection.request("list-sas", event="list-sa"))
    result = []
    for session in sessions:
        ident, login = session["id"], session["user"]
        if session["state"] != "ESTABLISHED" or not session["children"] or login not in logins:
            continue
        if not re.fullmatch(r"[0-9]{1,12}", ident):
            continue
        addresses = [str(ipaddress.ip_address(value)) for value in session["vpn_addresses"][:4]]
        binding = hashlib.sha256(json.dumps([generation, ident, login]).encode()).hexdigest()
        result.append({"id": ident, "login": login, "addresses": addresses, "age": session["age"], "review": binding})
        if len(result) > 32:
            break
    return result


def ike_session_controls(admin, guard, req, owner):
    roster = guest_inventory(admin, owner)
    logins = {owner, *roster["guests"]}
    action = req["action"]
    if action == "ikeHistory":
        desired = req.get("enabled")
        if type(desired) is not bool:
            raise GuardError("A recording preference is required.")
        if history_recording() is not (not desired):
            return {"state": "stale"}
        if os.path.lexists(admin.STATE):
            require_secure_directory(admin.STATE)
        if os.path.lexists(admin.STATE / "usage.db"):
            with owned_file(admin.STATE / "usage.db", 256 * 1024 * 1024):
                pass
        admin.dispatch({"action": "stats-toggle", "enabled": desired})
        if history_recording() is not desired:
            raise Conflict("The accounting state could not be verified.")
        return {"enabled": desired}
    try:
        with admin.Vici() as connection:
            rows = current_ike_sessions(admin, connection, logins)
            if action == "ikeDisconnect":
                guard.require_idle()
                ident = req.get("id")
                if not any(row["id"] == ident and row["review"] == req.get("review") for row in rows[:32]):
                    return {"state": "stale"}
                # Both operations use one socket to the same daemon. A restarted
                # charon cannot recycle this reviewed ID on a new connection.
                reply = connection.request("terminate", {"ike-id": ident, "timeout": "5000"})
                if reply.get("success") != "yes":
                    raise Conflict("The session disconnect could not be verified.")
                return {"disconnected": True}
            return {"recording": history_recording(), "sessions": rows[:32], "limited": len(rows) > 32}
    except (OSError, ValueError, RuntimeError, KeyError, IndexError):
        if action == "ikeSessionList":
            return {"recording": history_recording(), "sessions": None, "limited": False}
        raise


def manage_guests(req):
    files = bundle(req["files"], GUEST_PINNED)
    with exclusive_install():
        marker, ca = verified_instance(req["address"])
        if os.path.lexists("/etc/rookstride-pair") or os.path.lexists("/etc/single-vps-vpn/public-certificate.json"):
            raise Conflict("The gateway has changed since initial setup. Review its configuration.")
        with tempfile.TemporaryDirectory(prefix="rookstride-web-admin-", dir="/run") as tmp:
            stage_files(Path(tmp), files)
            path = str(Path(tmp) / "server")
            sys.path.insert(0, path)
            try:
                from rookstride import admin, engine_guard
                if req["action"] in ("ikeSessionList", "ikeHistory", "ikeDisconnect"):
                    return ike_session_controls(admin, engine_guard, req, marker["login"])
                if req["action"] == "filter":
                    return manage_filter(admin, engine_guard, req)
                if req["action"] == "usage":
                    if req.get("byAccount") is True:
                        roster = guest_inventory(admin, marker["login"])
                        logins = {roster["owner"], *roster["guests"]}
                        usage = live_ike_usage(admin, logins)
                        return {**usage, "monthly": monthly_ike_usage(admin.STATE, logins)}
                    return live_ike_usage(admin)
                return guest_action(admin, engine_guard, req, marker, ca)
            finally:
                sys.path.remove(path)


def manage_lifecycle(req):
    files = bundle(req["files"], LIFECYCLE_PINNED)
    with exclusive_install(), tempfile.TemporaryDirectory(prefix="rookstride-web-lifecycle-", dir="/run") as tmp:
        tree = Path(tmp)
        stage_files(tree, files)
        if req["action"] in ("ubuntuCheck", "ubuntuReview"):
            reinstall = load_reinstall(tree)
            if req["action"] == "ubuntuReview":
                require_single_for_reinstall()
                return reinstall_review(reinstall.plan({"version": req["ubuntu"]}))
            try:
                scope = reinstall.inspect()
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                return {"eligible": False}
            return {"eligible": True, "diskBytes": scope["disk_bytes"], "boot": scope["boot"]}
        verified_instance(req["address"], require_active=False)
        if any(os.path.lexists(path) for path in ("/etc/rookstride-pair",
                                                 "/var/lib/rookstride/jobs", "/etc/single-vps-vpn/public-certificate.json")):
            if req["action"] == "removeReview":
                return {"state": "conflict", "reason": "separate-removal-ownership"}
            raise Conflict("This gateway needs a separate ownership review before removal.")
        siblings = verified_native_siblings(req["address"])
        resolver_config = Path("/etc/unbound/unbound.conf.d")
        require_secure_directory(resolver_config)
        if any(path.name not in {"remote-control.conf", "root-auto-trust-anchor-file.conf", "single-vps-vpn.conf"}
               for path in resolver_config.glob("*.conf")):
            raise Conflict("Additional DNS resolver configuration needs review before VPN removal.")
        server = str(tree / "server")
        single = str(tree / "single")
        sys.path[:0] = [server, single]
        try:
            import reset
            import user_updates
            user_updates.ensure_no_runtime_update(destructive=True)
            reset.STATE = OWNER
            reset.PATHS = tuple(path for path in reset.PATHS if str(path) in WEB_RESET_PATHS)
            reset.SERVICES = UNITS
            if req["action"] == "removeReview":
                plan = reset.plan()
                return {"token": plan["token"]}
            receipt = reset.apply({"token": req["token"], "confirmation": req["confirmation"]})
            if (not receipt.get("reset") or any(unit_states().values())
                    or any(os.path.lexists(path) for path in WEB_RESET_PATHS)):
                raise GuardError("Removal could not be verified.")
            (OWNER / "verified.json").replace(OWNER / "removed.json")
            if siblings:
                return protocol_status(req["address"])
            return {"state": "removed"}
        finally:
            sys.path.remove(single)
            sys.path.remove(server)


def require_single_for_reinstall():
    if os.path.lexists("/etc/rookstride-pair"):
        raise Conflict("Use the original Double VPN tools for a paired gateway.")


def load_reinstall(tree):
    spec = importlib.util.spec_from_file_location("rookstride_ubuntu", tree / "reinstall/run.py")
    reinstall = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reinstall)
    return reinstall


def reinstall_review(plan):
    return {
        "token": plan["token"], "job": plan["job"], "ubuntu": plan["version"],
        "fingerprint": plan["fingerprint"], "diskBytes": plan["scope"]["disk_bytes"],
        "boot": plan["scope"]["boot"],
    }


def is_hex_id(value, length):
    return isinstance(value, str) and len(value) == length and re.fullmatch(r"[0-9a-f]+", value) is not None


def paired_topology(value, address, *, owned):
    expected_fields = PAIR_TOPOLOGY_FIELDS | (PAIR_ROUTE_FIELDS.keys() if owned else set())
    if not isinstance(value, dict) or set(value) != expected_fields:
        raise Conflict("The Double VPN topology does not match this reviewed server and role.")
    entry, exit_address = value["server"], value["exit_host"]
    entry_protocol, exit_protocol = value["entry_protocol"], value["exit_protocol"]
    role = value["role"]
    if (role not in ("entry", "exit") or not is_hex_id(value["pair"], 32)
            or value["engine"] != "native-v2" or not valid_address(entry) or not valid_address(exit_address)
            or entry == exit_address or address != (entry if role == "entry" else exit_address)
            or not isinstance(entry_protocol, str) or entry_protocol not in PAIR_ENTRY_PORTS
            or not isinstance(exit_protocol, str) or exit_protocol not in PAIR_EXIT_PORTS
            or type(value["vpn_port"]) is not int or value["vpn_port"] != PAIR_ENTRY_PORTS[entry_protocol]
            or type(value["tunnel_port"]) is not int or value["tunnel_port"] != PAIR_EXIT_PORTS[exit_protocol]
            or owned and (type(value["route_table"]) is not int
                          or any(value[key] != default for key, default in PAIR_ROUTE_FIELDS.items()))):
        raise Conflict("The Double VPN topology does not match this reviewed server and role.")
    return {**value, **PAIR_ROUTE_FIELDS}


def read_pair_manifest():
    with owned_file(PAIR_MANIFEST, 65536, private=True) as handle:
        raw = handle.read(65537)
    if len(raw) > 65536:
        raise GuardError("The owned Double VPN manifest exceeds its size limit.")
    manifest = json.loads(raw)
    if (not isinstance(manifest, dict) or manifest.get("version") != 2
            or manifest.get("bundle") not in PAIR_RECIPE_DIGESTS or manifest.get("resetting")):
        raise Conflict("The owned Double VPN configuration could not be verified.")
    return raw, manifest


def detect_pair_member(address):
    if not os.path.lexists(PAIR_MANIFEST):
        return None
    try:
        _, manifest = read_pair_manifest()
        if manifest.get("configured") is True:
            plan = paired_topology(manifest.get("plan"), address, owned=True)
            role = plan["role"]
            return {"state": "pairDetected", "role": role,
                    "peerAddress": plan["exit_host" if role == "entry" else "server"]}
    except (OSError, ValueError, KeyError):
        pass
    return None


def require_pair_for_reinstall(req):
    role = req["role"]
    if (role not in ("entry", "exit") or not is_hex_id(req["pair"], 32)
            or not is_hex_id(req["operation"], 32)):
        raise GuardError("Invalid Double VPN Ubuntu review.")
    raw, manifest = read_pair_manifest()
    if manifest.get("configured") is not True:
        raise Conflict("The owned Double VPN configuration could not be verified.")
    plan = paired_topology(manifest.get("plan"), req["address"], owned=True)
    if plan["pair"] != req["pair"] or plan["role"] != role:
        raise Conflict("The owned Double VPN does not match this reviewed server and role.")
    return hashlib.sha256(raw).hexdigest(), plan


def stage_pair_runtime(req, stream):
    plan = paired_topology(req["topology"], req["address"], owned=False)
    role = plan["role"]
    check_only = req["action"] == "pairRuntimeCheck"
    if (plan["exit_protocol"] not in PAIR_ROUTE_WORKERS
            and (role != "entry" or plan["entry_protocol"] not in PAIR_ROUTE_WORKERS)):
        raise GuardError("This Double VPN node does not require the Linux runtime.")
    machine, encoded = platform.machine(), req["routesPins"]
    if (machine not in ("x86_64", "aarch64") or req["runtimeArchitecture"] != machine
            or (stream is None) != check_only or not isinstance(encoded, str) or len(encoded) > 16384):
        raise GuardError("The VPN runtime does not match the target architecture.")
    pins = base64.b64decode(encoded, validate=True)
    if not hmac.compare_digest(hashlib.sha256(pins).hexdigest(), PAIR_ROUTE_PINS_SHA256):
        raise GuardError("The VPN runtime pins do not match the reviewed recipe.")
    asset = json.loads(pins)["assets"][machine]
    with exclusive_pair_reinstall():
        if os.path.lexists(PAIR_MANIFEST):
            _, manifest = read_pair_manifest()
            if paired_topology(manifest.get("plan"), req["address"], owned=True) != plan:
                raise Conflict("The existing Double VPN does not match this reviewed server and role.")
            if manifest.get("configured") and not runtime_ready(PAIR_ROUTE_WORKER_ROOT, asset):
                raise Conflict("The configured Double VPN runtime could not be verified.")
        elif any(os.path.lexists(path) for path in (
            PAIR_MANIFEST.parent, PAIR_RELEASE, CONFIG, *[SINGLE_STATE / method for method in PAIR_ENTRY_PORTS]
        )):
            raise Conflict("The server has an existing VPN setup. Inspect it before staging a Double VPN.")
        if check_only:
            return {"ready": runtime_ready(PAIR_ROUTE_WORKER_ROOT, asset)}
        install_route_runtime(PAIR_ROUTE_WORKER_ROOT, asset, stream)
        if not runtime_ready(PAIR_ROUTE_WORKER_ROOT, asset):
            raise GuardError("The installed VPN runtime could not be verified.")
    return {"ready": True}


def private_reinstall_plan():
    with owned_file(REINSTALL_STATE / "plan.json", 8192, private=True) as handle:
        raw = handle.read(8193)
    if len(raw) > 8192:
        raise GuardError("The Ubuntu review exceeds its size limit.")
    return json.loads(raw)


def verified_pair_recovery_recipe(expected=PAIR_RECIPE_DIGEST):
    """Verify the native installed recipe in pair_remote.py's bundle order."""
    digest = hashlib.sha256()
    remaining = MAX_PAIR_RECIPE_BYTES
    for folder in PAIR_RECIPE_FOLDERS:
        root = PAIR_RELEASE / folder
        require_secure_directory(root)
        for path in sorted(root.rglob("*"), key=lambda item: item.as_posix()):
            if path.is_symlink():
                raise GuardError("The owned Double VPN recipe has changed.")
            if "__pycache__" in path.parts or path.suffix == ".pyc" or path.is_dir():
                continue
            raw = read_owned(path, remaining)
            remaining -= len(raw)
            digest.update(path.relative_to(PAIR_RELEASE).as_posix().encode())
            digest.update(raw)
    if expected not in PAIR_RECIPE_DIGESTS or not hmac.compare_digest(digest.hexdigest(), expected):
        raise GuardError("The owned Double VPN recipe has changed.")


def recovery_snapshot_digest(snapshot):
    # The only per-export field is the outer timestamp. The native export
    # already strips transient metrics fields. Match pairArchiveDigest for
    # admitted native snapshots and reject ambiguous cross-language values.
    def valid(value):
        if type(value) is dict:
            return all(re.fullmatch(r"[ -~]+", key) and not key.isdigit() and valid(item)
                       for key, item in value.items())
        if type(value) is list:
            return all(valid(item) for item in value)
        if type(value) is int:
            return abs(value) <= (2**53 - 1)
        return value is None or type(value) in (str, bool)

    identity = {key: value for key, value in snapshot.items() if key != "created"}
    if not valid(identity):
        raise GuardError("The owned Double VPN recovery identity is invalid.")
    return hashlib.sha256(json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def require_current_pair_snapshot(plan, snapshot_digest):
    if not is_hex_id(snapshot_digest, 64):
        raise GuardError("Invalid Double VPN recovery identity.")
    _, manifest = read_pair_manifest()
    verified_pair_recovery_recipe(manifest["bundle"])
    # The caller already holds all three lifecycle locks. Invoke only export
    # through the verified helper without its CLI's second lock acquisition.
    source = "import sys,json;sys.path.insert(0,sys.argv[1]);import recovery;print(json.dumps(recovery.dispatch({'action':'export'})))"
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-X", "pycache_prefix=/dev/null", "-c", source, str(PAIR_RELEASE / "server")],
        env=SAFE_ENV, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=36, check=False,
    )
    if result.returncode or len(result.stdout) > MAX_PAIR_SNAPSHOT_BYTES:
        raise Conflict("The current Double VPN recovery identity could not be verified.")
    snapshot = json.loads(result.stdout)
    role = plan["role"]
    protocol = plan["entry_protocol" if role == "entry" else "exit_protocol"]
    endpoint = plan["server" if role == "entry" else "exit_host"]
    port = plan["vpn_port" if role == "entry" else "tunnel_port"]
    state = snapshot.get("state") if isinstance(snapshot, dict) else None
    if (not isinstance(snapshot, dict) or snapshot.get("schema") != 2
            or snapshot.get("adapter") != protocol + "-identity-v1"
            or snapshot.get("purpose") != "rookstride-owner-recovery-node"
            or snapshot.get("deployment") != plan["pair"] or snapshot.get("role") != role
            or snapshot.get("plan") != plan or not isinstance(state, dict) or state.get("protocol") != protocol
            or state.get("server") != endpoint or type(state.get("port")) is not int or state.get("port") != port
            or state.get("access_mode", None if protocol == "ikev2" else "profile") != "profile"):
        raise Conflict("The current Double VPN recovery identity does not match the reviewed role.")
    if not hmac.compare_digest(recovery_snapshot_digest(snapshot), snapshot_digest):
        raise PairSnapshotChanged("The Double VPN accounts, identity or filtering changed after the recovery archive was captured.")


def require_pair_reinstall_plan(reinstall, req, manifest, topology):
    plan = private_reinstall_plan()
    if (not isinstance(plan, dict) or not is_hex_id(req["job"], 32) or plan.get("job") != req["job"]
            or not isinstance(req["fingerprint"], str)
            or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", req["fingerprint"])
            or plan.get("fingerprint") != req["fingerprint"]
            or plan.get("paired_operation") != req["operation"]
            or plan.get("pair_manifest") != manifest or plan.get("version") not in SUPPORTED_LTS
            or ("ubuntu" in req and plan["version"] != req["ubuntu"])
            or not is_hex_id(plan.get("token"), 64)
            or not is_hex_id(plan.get("recovery_snapshot"), 64)
            or plan["expires"] <= time.time()
            or reinstall.scope_digest(plan["scope"]) != reinstall.scope_digest(reinstall.inspect())):
        raise Conflict("The paired Ubuntu review no longer matches this job or system disk.")
    require_current_pair_snapshot(topology, plan["recovery_snapshot"])
    return plan


def manage_pair_reinstall_review(req):
    files = bundle(req["files"], LIFECYCLE_PINNED)
    with exclusive_pair_reinstall(), tempfile.TemporaryDirectory(prefix="rookstride-pair-review-", dir="/run") as tmp:
        manifest, topology = require_pair_for_reinstall(req)
        tree = Path(tmp)
        stage_files(tree, files)
        reinstall = load_reinstall(tree)
        if req["action"] == "pairUbuntuPlan":
            return {"token": require_pair_reinstall_plan(reinstall, req, manifest, topology)["token"]}
        require_current_pair_snapshot(topology, req["snapshot"])
        reviewed = reinstall.plan({"version": req["ubuntu"], "paired_operation": req["operation"]})
        plan = private_reinstall_plan()
        if plan.get("job") != reviewed["job"] or plan.get("paired_operation") != req["operation"]:
            raise Conflict("The paired Ubuntu plan changed during review.")
        plan["pair_manifest"] = manifest
        plan["recovery_snapshot"] = req["snapshot"]
        reinstall.atomic(REINSTALL_STATE / "plan.json", plan)
        return {**reinstall_review(reviewed), "machine": reviewed["scope"]["machine"]}


def resume_reinstall(job=None):
    path = REINSTALL_STATE / "current.json"
    if not os.path.lexists(path):
        return None
    require_secure_directory(REINSTALL_STATE)
    current = json.loads(read_owned(path, 1024)).get("job")
    if not isinstance(current, str) or not re.fullmatch(r"[a-f0-9]{32}", current):
        raise GuardError("The recorded Ubuntu job cannot be verified.")
    if job is not None and current != job:
        return None
    folder = REINSTALL_STATE / current
    require_secure_directory(folder)
    result = json.loads(read_owned(folder / "status.json", 4096))
    if result.get("job") != current or result.get("state") not in ("preparing", "rebooting", "failed", "cancelled"):
        raise GuardError("The recorded Ubuntu job cannot be verified.")
    return result


def reinstall_status(result):
    return {
        "state": result["state"],
        "job": result["job"],
        "ubuntu": result["version"],
        "fingerprint": result["fingerprint"],
    }


def verified_reinstall_receipt(version, job=None):
    if not version:
        return False
    try:
        require_secure_directory(REINSTALL_RESULT.parent)
        with owned_file(REINSTALL_RESULT, 2048, private=True) as receipt:
            result = json.load(receipt)
        return (
            set(result) == {"job", "version", "state", "message"}
            and isinstance(result["job"], str)
            and re.fullmatch(r"[a-f0-9]{32}", result["job"])
            and (job is None or result["job"] == job)
            and result["version"] == version
            and result["state"] == "complete"
        )
    except (OSError, TypeError, ValueError):
        return False


def reinstall_bundle(encoded):
    if not isinstance(encoded, str) or len(encoded) > 620 * 1024:
        raise GuardError("The reinstall recipe archive is too large.")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(encoded, validate=True))) as archive:
            content = archive.read(2 * 1024**2 + 1)
        if len(content) > 2 * 1024**2:
            raise GuardError("The reinstall recipe archive is too large.")
        files = json.loads(content)
        if not isinstance(files, dict) or len(files) > 64:
            raise GuardError("Unexpected reinstall recipe archive.")
        data = {}
        digest = hashlib.sha256()
        for name in sorted(files):
            if (not name.startswith("reinstall/") or
                    any(part in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._-]+", part) for part in name.split("/"))):
                raise GuardError("Unexpected reinstall recipe file.")
            value = base64.b64decode(files[name], validate=True)
            data[name] = value
            digest.update(name.encode() + b"\0" + value + b"\0")
        if digest.hexdigest() == REINSTALL_BUNDLE_DIGEST:
            return data
    except (OSError, EOFError, ValueError, TypeError):
        pass
    raise GuardError("The reinstall bundle does not match the reviewed recipe.")


def apply_reinstall(req):
    files = reinstall_bundle(req["files"])
    paired = req["action"] == "pairUbuntuApply"
    lock = exclusive_pair_reinstall if paired else exclusive_install
    with lock(), tempfile.TemporaryDirectory(prefix="rookstride-web-reinstall-", dir="/run") as tmp:
        if paired:
            manifest, topology = require_pair_for_reinstall(req)
        else:
            require_single_for_reinstall()
        require_secure_directory(REINSTALL_STATE)
        tree = Path(tmp)
        stage_files(tree, files)
        reinstall = load_reinstall(tree)
        if paired:
            plan = require_pair_reinstall_plan(reinstall, req, manifest, topology)
            if plan["token"] != req["token"] or req["confirmation"] != reinstall.CONFIRM:
                raise GuardError("The paired Ubuntu confirmation does not match the reviewed job.")
        else:
            plan = json.loads(read_owned(REINSTALL_STATE / "plan.json", 8192))
            if (plan.get("job") != req["job"] or plan.get("fingerprint") != req["fingerprint"]
                    or "paired_operation" in plan):
                raise GuardError("The reviewed Ubuntu plan changed.")
        result = reinstall.start({
            "token": req["token"], "confirmation": req["confirmation"],
            "password": req["password"],
        })
        return reinstall_status(result)


def dispatch(req, stream=None):
    if not isinstance(req, dict):
        raise GuardError("Invalid request.")
    action = req.get("action")
    base = {"action", "address"}
    accounts = base | {"files"}
    paired = accounts | PAIR_UBUNTU_FIELDS
    erase = {"job", "fingerprint", "token", "confirmation", "password"}
    expected = {"inspect": (base, {"action"}), "inspectPairNode": (base,), "install": (base | {"login", "vpnPassword", "files"},),
                "ikeCoexistReview": (base,),
                "health": (base,), "filter": (accounts, accounts | {"level"}), "usage": (accounts,),
                "ikeSessionList": (accounts,), "ikeHistory": (accounts | {"enabled"},),
                "ikeDisconnect": (accounts | {"id", "review"},),
                "guests": (accounts,), "profile": (accounts, accounts | {"login"}),
                "grant": (accounts | {"login", "vpnPassword", "revision"},),
                "editLabel": (accounts | {"login", "field", "value", "revision"},),
                "rotate": (accounts | {"login", "vpnPassword", "revision"},),
                "revoke": (accounts | {"login", "revision"},),
                "removeReview": (accounts,), "ubuntuCheck": (accounts,),
                "ubuntuReview": (accounts | {"ubuntu"},),
                "ubuntuApply": (accounts | erase,),
                "pairUbuntuReview": (paired | {"ubuntu", "snapshot"},),
                "pairUbuntuPlan": (paired | {"job", "fingerprint", "ubuntu"},),
                "pairUbuntuApply": (paired | erase,),
                "pairRuntime": (base | {"topology", "runtimeArchitecture", "routesPins"},),
                "pairRuntimeCheck": (base | {"topology", "runtimeArchitecture", "routesPins"},),
                "ubuntuStatus": (base | {"job"},),
                "ubuntuVerify": (base | {"job", "ubuntu"},),
                "removeApply": (accounts | {"token", "confirmation"},),
                "protocolStatus": (base,), "protocolUsers": (accounts,),
                "protocolFilter": (accounts, accounts | {"level"}, accounts | {"enabled"}, accounts | {"repairDns"}),
                "protocolUsage": (accounts,),
                "protocolReview": (accounts | {"login"}, accounts | {"login", "method"}),
                "protocolApply": (accounts | {"login", "port"}, accounts | {"login", "method", "port"},
                                  accounts | {"login", "method", "port", "runtimeArchitecture"}),
                "protocolProfile": (accounts | {"login"},),
                "protocolGrant": (accounts | {"login", "revision"},),
                "protocolEditLabel": (accounts | {"login", "field", "value", "revision"},),
                "protocolRevoke": (accounts | {"login", "revision"},),
                "protocolRemoveReview": (accounts,),
                "protocolRemoveApply": (accounts | {"token", "confirmation"},)}
    if action == "inspect" and req.get("detectPair") is True:
        expected[action] += (base | {"detectPair"},)
    if action == "profile" and req.get("includeVpnPassword") is True:
        expected[action] = (accounts | {"login", "includeVpnPassword"},)
    if action == "install" and req.get("additional") is True:
        expected[action] = tuple(keys | {"additional"} for keys in expected[action])
    if isinstance(action, str):
        fields = expected.get(action, ())
        if action in ("protocolReview", "protocolApply") and req.get("additional") is True:
            expected[action] = tuple(keys | {"additional"} for keys in fields if "method" in keys)
        elif action == "usage" or action.startswith("protocol") and fields:
            if "method" in req and action.startswith("protocol"):
                fields = tuple(keys | {"method"} for keys in fields)
            if action in ("usage", "protocolUsage") and req.get("byAccount") is True:
                fields = tuple(keys | {"byAccount"} for keys in fields)
            expected[action] = fields
    if not isinstance(action, str) or set(req) not in expected.get(action, ()):
        raise GuardError("Unknown action or fields.")
    if "method" in req and req["method"] not in SINGLE_METHODS and not (
        action == "protocolStatus" and req["method"] == "ikev2"
    ):
        raise GuardError("Unsupported VPN method.")
    if "runtimeArchitecture" in req and req["runtimeArchitecture"] not in ("x86_64", "aarch64"):
        raise GuardError("Unknown VPN runtime architecture.")
    if "address" in req and not valid_address(req["address"]):
        raise GuardError("A public IPv4 address is required.")
    version = eligible_version()
    if action == "ubuntuVerify":
        if not version or not verified_reinstall_receipt(req["ubuntu"], req["job"]):
            return {"state": "waiting"}
        machine_id = Path("/etc/machine-id").read_bytes().strip()
        if not re.fullmatch(rb"[a-f0-9]{32}", machine_id):
            return {"state": "waiting"}
        return {"state": "returned", "ubuntu": version}
    if not version:
        return {"state": "unsupported", "message": "Use a fresh Ubuntu 22.04, 24.04 or 26.04 LTS amd64 or arm64 VPS with root access and systemd."}
    if action == "ubuntuStatus":
        with exclusive_install(check_reinstall=False):
            job = resume_reinstall(req["job"])
            if job:
                return reinstall_status(job)
            plan_file = REINSTALL_STATE / "plan.json"
            if os.path.lexists(plan_file):
                require_secure_directory(REINSTALL_STATE)
                plan = json.loads(read_owned(plan_file, 8192))
                if plan.get("job") == req["job"] and plan["expires"] < time.time():
                    return reinstall_status({**plan, "state": "expired"})
            return {"state": "waiting"}
    job = resume_reinstall()
    if job and job["state"] in ("preparing", "rebooting"):
        if action == "inspect":
            return {"state": "occupied", "os": f"Ubuntu {version}"}
        raise Conflict("An Ubuntu reinstall is already in progress.")
    if action == "inspect":
        if req.get("detectPair") is True:
            detected = detect_pair_member(req["address"])
            if detected:
                return detected
        return {**inspect(req.get("address")), "os": f"Ubuntu {version}"}
    if action == "inspectPairNode":
        return {**inspect_pair_node(), "os": f"Ubuntu {version}"}
    if action in ("pairRuntime", "pairRuntimeCheck"):
        return stage_pair_runtime(req, stream)
    if action == "install":
        return {**install(req), "os": f"Ubuntu {version}"}
    if action == "ikeCoexistReview":
        with exclusive_install():
            return {"eligible": ike_addition_ready(req["address"])}
    if action == "health":
        with exclusive_install():
            verified_instance(req["address"], require_active=False)
            services = unit_states()
            return {"vpn": services["strongswan-starter"], "filter": services["adguardhome"],
                    "resolver": services["unbound"], "firewall": services["single-vps-vpn-firewall"]}
    if action in ("removeReview", "removeApply", "ubuntuCheck", "ubuntuReview"):
        return manage_lifecycle(req)
    if action in ("pairUbuntuReview", "pairUbuntuPlan"):
        return manage_pair_reinstall_review(req)
    if action in ("ubuntuApply", "pairUbuntuApply"):
        return apply_reinstall(req)
    if action == "protocolStatus":
        return protocol_status(req["address"], req.get("method"))
    if action.startswith("protocol"):
        return manage_protocol(req, stream)
    return manage_guests(req)


def main():
    os.umask(0o077)
    try:
        stream = sys.stdin.buffer
        raw = stream.readline(MAX_REINSTALL_REQUEST + 2)
        size = len(raw.removesuffix(b"\n"))
        if size > MAX_REINSTALL_REQUEST:
            raise GuardError("Request exceeds the size limit.")
        request = json.loads(raw)
        if size > MAX_REQUEST and (not isinstance(request, dict) or request.get("action") not in ("ubuntuApply", "pairUbuntuApply")):
            raise GuardError("Request exceeds the size limit.")
        has_archive = (isinstance(request, dict) and "runtimeArchitecture" in request
                       and request.get("action") != "pairRuntimeCheck")
        if not has_archive and stream.read(1):
            raise GuardError("The request contains unexpected additional data.")
        ssh_connection = os.environ.get("SSH_CONNECTION", "")
        os.environ.clear()
        os.environ.update(SAFE_ENV, SSH_CONNECTION=ssh_connection)
        # A browser disconnect must not signal an installer halfway through its plan.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        answer = dispatch(request, stream if has_archive else None)
    except RecipeFailure as exc:
        answer = {"state": "failed", "stage": str(exc)}
    except PairSnapshotChanged as exc:
        answer = {"state": "conflict", "reason": "pair-snapshot-changed", "message": str(exc)}
    except Conflict as exc:
        answer = {"state": "conflict", "message": str(exc)}
    except GuardError as exc:
        answer = {"state": "failed", "message": str(exc)}
    except Exception:
        answer = {"state": "failed", "message": "The gateway operation could not be verified. Inspect the server before retrying."}
    print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    main()
