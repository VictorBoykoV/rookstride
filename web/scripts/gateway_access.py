#!/usr/bin/env python3
"""Inspect and manage credentials for a verified standalone authority."""

from contextlib import closing, contextmanager
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time


METHODS = {
    "awg", "xray", "openvpn", "xhttp", "hysteria2", "outline",
    "shadowsocks", "trusttunnel", "naive",
}
ROLES = ("infrastructure", "user_manager", "viewer")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
SSH_CONFIG = "etc/ssh/sshd_config.d/80-rookstride-access.conf"
SUDO_CONFIG = "etc/sudoers.d/rookstride-access"
HELPER = "usr/local/sbin/rookstride-access"
HELPER_LAUNCHER = b"#!/bin/sh\nexec /usr/bin/python3 -I /opt/rookstride-access/scoped_access.py\n"
CONFIG_MARKER = b"# Rookstride scoped administration v1\n"
SUBJECTS = {"device": "dev-", "invitation": "inv-"}
ENTRY_LIMIT = 40


def owned(path, uid, *, directory=False, private=False):
    metadata = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    mask = 0o077 if private else 0o022
    if not kind(metadata.st_mode) or metadata.st_uid != uid or metadata.st_mode & mask:
        raise ValueError("untrusted ownership")


def json_file(path, uid, maximum):
    owned(path.parent, uid, directory=True)
    owned(path, uid, private=True)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("oversized metadata")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("unexpected metadata")
    return value


def owned_instance(root, uid, address, method):
    if os.path.lexists(root / "etc/rookstride-pair/manifest.json"):
        raise ValueError("standalone protocol required")
    record = json_file(root / "var/lib/rookstride-web-gateway/protocol.json", uid, 4096)
    instance, job, bundle = (record.get(key, "") for key in ("instance", "job", "bundle"))
    if (record.get("method", "xray") != method or record.get("address") != address
            or not all(isinstance(item, str) for item in (instance, job, bundle))
            or not re.fullmatch(r"[0-9a-f]{32}", instance)
            or not re.fullmatch(r"[0-9a-f]{32}", job)
            or not re.fullmatch(r"[0-9a-f]{64}", bundle)):
        raise ValueError("changed protocol marker")
    state = root / "var/lib/rookstride-single"
    owned(state, uid, directory=True)
    owned(state / "jobs", uid, directory=True)
    installed = json_file(state / method / "state.json", uid, 262144)
    finished = json_file(state / "jobs" / job / "status.json", uid, 65536)
    if (installed.get("owner") != "rookstride-single-v1"
            or installed.get("server") != address or installed.get("protocol") != method
            or installed.get("instance") != instance or installed.get("pair")
            or installed.get("pair_dns") or installed.get("coexist_pair")
            or finished.get("state") != "complete" or finished.get("protocol") != method
            or finished.get("bundle") != bundle
            or finished.get("install_context", {}).get("instance") != instance):
        raise ValueError("changed protocol installation")
    return instance


def configured_marker(path, uid):
    owned(path.parent, uid, directory=True)
    owned(path, uid)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if stream.read(len(CONFIG_MARKER)) != CONFIG_MARKER:
            raise ValueError("unknown admin configuration")


def matching_counts(db, query, scope, *parameters):
    rows = db.execute(query, (*parameters, *scope))
    counts = dict(rows)
    if any(role not in ROLES or not 0 < count <= 4096 for role, count in counts.items()):
        raise ValueError("unsupported role inventory")
    return counts


SCOPE = """AND CASE json_extract(granted.value, '$.scope.kind')
    WHEN 'server' THEN json_extract(granted.value, '$.scope.id') = ?
    WHEN 'deployment' THEN json_extract(granted.value, '$.scope.id') = ?
    WHEN 'protocol' THEN json_extract(granted.value, '$.scope.id') = ?
    ELSE 0 END
    AND (json_type(granted.value, '$.scope.users') IS NULL
        OR json_extract(granted.value, '$.scope.users') IN ('own', 'all'))
    GROUP BY role"""

DEVICE_CREDENTIALS = """FROM records AS device
JOIN records AS granted ON granted.kind='grant' AND granted.id=json_extract(device.value, '$.grant_id')
JOIN records AS credential ON credential.kind='credential' AND credential.id=json_extract(device.value, '$.account')
WHERE device.kind='device' AND json_extract(credential.value, '$.kind')='device'
    AND json_extract(credential.value, '$.device_id')=device.id
    AND json_type(device.value, '$.revoked')='false'
    AND json_type(granted.value, '$.revoked')='false'
    AND json_type(credential.value, '$.revoked')='false' """

INVITATION_CREDENTIALS = """FROM records AS granted
JOIN records AS credential ON credential.kind='credential' AND credential.id=json_extract(granted.value, '$.account')
WHERE granted.kind='invitation' AND json_extract(credential.value, '$.kind')='bootstrap'
    AND json_extract(credential.value, '$.invitation_id')=granted.id
    AND json_type(granted.value, '$.claimed_device')='null'
    AND json_type(granted.value, '$.revoked')='false'
    AND json_type(credential.value, '$.revoked')='false'
    AND json_type(granted.value, '$.expires')='integer' AND json_extract(granted.value, '$.expires') > ? """

ROLE_COUNTS = "SELECT json_extract(granted.value, '$.role') AS role, count(*) "
DEVICES = ROLE_COUNTS + DEVICE_CREDENTIALS + SCOPE
INVITATIONS = ROLE_COUNTS + INVITATION_CREDENTIALS + SCOPE

PROTOCOL_SCOPE = """AND json_extract(granted.value, '$.scope.kind')='protocol'
    AND json_extract(granted.value, '$.scope.id')=?
    AND json_extract(granted.value, '$.scope.users') IN ('own', 'all')"""


def subject_id(kind, ident):
    return (isinstance(kind, str) and kind in SUBJECTS and isinstance(ident, str)
            and re.fullmatch(SUBJECTS[kind] + r"[0-9a-f]{32}", ident))


def protocol_subjects(db, object_id, now, subject=None, role_change=False):
    entries = []
    for kind, alias, clauses, parameters, account_prefix in (
        ("device", "device", DEVICE_CREDENTIALS, (), "rsd"),
        ("invitation", "granted", INVITATION_CREDENTIALS, (now,), "rsb"),
    ):
        if (subject and subject[0] != kind) or (role_change and kind != "device"):
            continue
        parameters += (object_id,)
        selector = ""
        if subject:
            selector = f" AND {alias}.id=?"
            parameters += (subject[1],)
        private_columns = """
            , granted.id, json_extract(granted.value, '$.id'), json_extract(granted.value, '$.scope.users'),
            (SELECT count(*) FROM records AS linked WHERE linked.kind='device'
                AND json_extract(linked.value, '$.grant_id')=granted.id)
        """ if role_change else ""
        # SQL segments come only from the two fixed queries and role lookup above.
        rows = db.execute(
            f"""SELECT {alias}.id, json_extract({alias}.value, '$.id'),
                json_extract({alias}.value, '$.name'), json_extract(granted.value, '$.role'),
                json_extract(granted.value, '$.expires'), credential.id {private_columns}
                {clauses} {PROTOCOL_SCOPE} {selector} ORDER BY {alias}.id LIMIT {ENTRY_LIMIT + 1}""",
            parameters,
        )
        for ident, stored_id, name, role, expires, account, *grant_details in rows:
            if (not subject_id(kind, ident) or stored_id != ident or role not in ROLES
                    or not isinstance(name, str) or not 1 <= len(name.encode()) <= 256
                    or not re.fullmatch(account_prefix + r"[0-9a-f]{20}", account)):
                raise ValueError("unsafe administrator credential record")
            result = {"kind": kind, "id": ident, "name": name, "role": role}
            if kind == "invitation":
                result["expires"] = expires
            if role_change:
                grant, stored_grant, users, device_count = grant_details
                if stored_grant != grant or not re.fullmatch(r"grant-[0-9a-f]{32}", grant) or device_count != 1:
                    continue
                result["grant_id"] = grant
                result["scope"] = {"kind": "protocol", "id": object_id, "users": users}
            entries.append(result)
    return entries


AUDIT_OPERATIONS = {
    "invitations.create", "invitations.revoke", "devices.revoke", "grants.update", "users.list", "users.create", "users.update", "users.revoke", "users.profile",
    "usage.read", "services.review", "services.apply", "filtering.read", "filtering.review", "filtering.apply",
}


def protocol_activity(db, object_id):
    # Never forward free-form operations, remote error messages or unrelated authority events.
    operations = sorted(AUDIT_OPERATIONS)
    places = ",".join("?" for _ in operations)
    rows = db.execute(f"""SELECT at, actor, operation, result FROM audit
        WHERE object_id=? AND operation IN ({places}) AND result IN ('allowed','denied-or-failed')
        ORDER BY seq DESC LIMIT ?""", (object_id, *operations, ENTRY_LIMIT + 1)).fetchall()
    events = []
    for at, actor, operation, outcome in rows[:ENTRY_LIMIT]:
        if (type(at) is not int or not 0 < at <= 253402300799 or not isinstance(actor, str)
                or not re.fullmatch(r"@owner|dev-[0-9a-f]{32}|rs[bd][0-9a-f]{20}", actor)):
            continue
        events.append({"at": at, "actor": actor, "operation": operation, "outcome": outcome})
    return {"state": "enabled", "events": events, "truncated": len(rows) > ENTRY_LIMIT}


def matches_endpoint(endpoint, target):
    if (not isinstance(endpoint, dict) or set(endpoint) != {"host", "host_key", "port", "fingerprint"}
            or endpoint["host"] != target["address"] or endpoint["port"] != target["sshPort"]
            or endpoint["fingerprint"] != target["fingerprint"]):
        return False
    line = endpoint["host_key"]
    if not isinstance(line, str) or len(line) > 1024:
        return False
    parts = line.split(" ")
    if len(parts) != 2 or parts[0] != target["keyType"] or parts[0] not in ("ssh-ed25519", "ecdsa-sha2-nistp256"):
        return False
    key = base64.b64decode(parts[1], validate=True)
    name = parts[0].encode()
    return (key.startswith(len(name).to_bytes(4, "big") + name) and
            "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip("=") == target["fingerprint"])


def authority_snapshot(root, db, uid, instance, method, now, action=None, subject=None, role_change=False, target=None):
    row = db.execute("""SELECT json_extract(value, '$.server_id'),
        json_extract(value, '$.deployment_id'), json_extract(value, '$.revision'),
        json_type(value, '$.disabled') FROM records WHERE kind='meta' AND id='config'""").fetchone()
    if row is None:
        raise ValueError("unknown standalone authority")
    server, deployment, revision, disabled = row
    if (not all(isinstance(item, str) and ID.fullmatch(item) for item in (server, deployment))
            or type(revision) is not int or revision < 1 or disabled not in (None, "true", "false")):
        raise ValueError("unknown authority metadata")
    if db.execute("""SELECT 1 FROM records WHERE kind='peer'
        OR (kind='credential' AND json_extract(value, '$.kind')='peer')
        OR (kind='object' AND json_extract(value, '$.server_id') IS NOT ?)
        LIMIT 1""", (server,)).fetchone():
        raise ValueError("peer authority is outside standalone status")
    if disabled == "true":
        return {"state": "disabled"}
    configured_marker(root / SSH_CONFIG, uid)
    configured_marker(root / SUDO_CONFIG, uid)
    configured_helper = root / HELPER
    owned(configured_helper.parent, uid, directory=True)
    owned(configured_helper, uid)
    if not configured_helper.stat().st_mode & stat.S_IXUSR:
        raise ValueError("inactive admin configuration")
    object_id = "vpn-" + hashlib.sha256(f"{server}:{method}:{instance}".encode()).hexdigest()[:24]
    binding = db.execute("""SELECT json_extract(value, '$.kind'), json_extract(value, '$.id'),
        json_extract(value, '$.server_id'), json_extract(value, '$.deployment_id'),
        json_extract(value, '$.protocol'), json_extract(value, '$.instance')
        FROM records WHERE kind='object' AND id=?""", (object_id,)).fetchone()
    if binding is None:
        return {"state": "notRegistered"}
    if binding != ("protocol", object_id, server, deployment, method, instance):
        raise ValueError("changed authority object")
    if action == "audit":
        return protocol_activity(db, object_id)
    if action == "binding":
        endpoint = json.loads(db.execute("""SELECT json_extract(value,'$.endpoint') FROM records
            WHERE kind='meta' AND id='config'""").fetchone()[0])
        if not matches_endpoint(endpoint, target):
            return {"state": "unavailable"}
        return {"state": "enabled", "server": server, "object": object_id, "revision": revision}
    if action == "inventory":
        entries = protocol_subjects(db, object_id, now, subject, role_change)
        result = {"state": "enabled", "revision": revision, "entries": entries[:ENTRY_LIMIT],
                  "truncated": len(entries) > ENTRY_LIMIT}
        if subject:  # Internal mutation binding; omitted from browser inventory.
            result["object"] = object_id
        return result
    scope = (server, deployment, object_id)
    devices = matching_counts(db, DEVICES, scope)
    invitations = matching_counts(db, INVITATIONS, scope, now)
    return {"state": "enabled", "roles": [
        {"role": role, "devices": devices.get(role, 0), "invitations": invitations.get(role, 0)}
        for role in ROLES
    ]}


def inspect(request, root=Path("/"), uid=0, now=None, subject=None, role_change=False, target=None):
    if not isinstance(request, dict) or not (set(request) == {"address", "method"} or
            set(request) == {"action", "address", "method"} and request["action"] in ("inventory", "audit", "binding")):
        raise ValueError("invalid access request")
    address, method = request["address"], request["method"]
    if (not isinstance(address, str) or str(ipaddress.IPv4Address(address)) != address
            or not isinstance(method, str) or method not in METHODS):
        raise ValueError("invalid protocol target")
    instance = owned_instance(root, uid, address, method)
    directory = root / "var/lib/rookstride-access"
    if not any(os.path.lexists(item) for item in (directory, root / SSH_CONFIG, root / SUDO_CONFIG, root / HELPER)):
        return {"state": "notEnabled"}
    owned(directory, uid, directory=True, private=True)
    path = directory / "authority.sqlite"
    owned(path, uid, private=True)
    for suffix in ("-wal", "-shm"):
        companion = path.with_name(path.name + suffix)
        if os.path.lexists(companion):
            owned(companion, uid, private=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        deadline = time.monotonic() + 5
        db.set_progress_handler(lambda: time.monotonic() >= deadline, 1000)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        result = authority_snapshot(root, db, uid, instance, method,
                                    int(time.time()) if now is None else now,
                                    request.get("action"), subject, role_change, target)
    if owned_instance(root, uid, address, method) != instance:
        raise ValueError("concurrent protocol replacement")
    return result


@contextmanager
def management_lock(root, uid):
    lock_path = root / "run/rookstride-management.lock"
    owned(lock_path.parent, uid, directory=True)
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                           0o600), "rb+") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022 or info.st_nlink != 1:
            raise ValueError("unexpected management lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def checked_helper(root, uid):
    helper = root / HELPER
    with os.fdopen(os.open(helper, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if stream.read(len(HELPER_LAUNCHER) + 1) != HELPER_LAUNCHER:
            raise ValueError("unrecognized native dispatcher")
    native = root / "opt/rookstride-access/scoped_access.py"
    owned(native.parent, uid, directory=True)
    owned(native, uid)
    return helper


def issue_invitation(request, root=Path("/"), uid=0, dispatch=subprocess.run):
    if (set(request) != {"action", "target", "method", "role", "name", "binding"}
            or request["action"] != "issue" or request["role"] not in ROLES
            or not isinstance(request["name"], str) or not 0 < len(request["name"].strip()) <= 80
            or len(request["name"]) > 80 or any(ord(char) < 32 or ord(char) == 127 for char in request["name"])):
        raise ValueError("invalid invitation")
    target, binding = request["target"], request["binding"]
    with management_lock(root, uid):
        current = inspect({"action": "binding", "address": target["address"], "method": request["method"]},
                          root, uid, target=target)
        if (current.get("state") != "enabled" or current != binding):
            return {"state": "conflict"}
        scope = {"kind": "protocol", "id": current["object"], "users": "own"}
        payload = {"schema": 1, "operation": "invitations.create", "expected_revision": current["revision"],
                   "role": request["role"], "scope": scope, "name": request["name"], "ttl_seconds": 3600,
                   "object_id": current["object"]}
        result = dispatch([str(checked_helper(root, uid))], input=json.dumps(payload).encode(), capture_output=True,
                          timeout=16, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
        if result.returncode or len(result.stdout) > 8192:
            return {"state": "unavailable"}
        response = json.loads(result.stdout)
        receipt = response.get("result", {})
        invite = receipt.get("invitation", {})
        bootstrap = invite.get("bootstrap", {})
        if (response.get("ok") is not True or receipt.get("schema") != 1
                or receipt.get("revision") != current["revision"] + 1
                or set(invite) != {"purpose", "schema", "invitation_id", "server_id", "endpoint", "role",
                                   "scope", "expires", "bootstrap"}
                or invite["purpose"] != "rookstride.admin.invitation" or invite["schema"] != 1
                or invite["role"] != request["role"] or invite["scope"] != scope
                or invite["server_id"] != current["server"] or not matches_endpoint(invite["endpoint"], target)
                or not subject_id("invitation", invite["invitation_id"]) or receipt.get("invitation_id") != invite["invitation_id"]
                or type(invite["expires"]) is not int or not time.time() < invite["expires"] <= time.time() + 3600
                or set(bootstrap) != {"account", "private_key"} or not re.fullmatch(r"rsb[0-9a-f]{20}", bootstrap["account"])
                or len(bootstrap["private_key"]) > 4096 or not re.fullmatch(
                    r"-----BEGIN RSA PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+\n-----END RSA PRIVATE KEY-----\n?", bootstrap["private_key"])):
            return {"state": "unavailable"}
        return {"state": "issued", "invitation": invite}


def change_credential(request, root=Path("/"), uid=0, dispatch=subprocess.run):
    role_change = request.get("action") == "role"
    fields = {"action", "address", "method", "kind", "id", "revision"}
    if role_change:
        fields.add("role")
    if set(request) != fields or request["action"] not in ("revoke", "role"):
        raise ValueError("invalid administrator change request")
    kind, ident, revision = request["kind"], request["id"], request["revision"]
    if (not subject_id(kind, ident) or type(revision) is not int or not 1 <= revision < 2**53
            or (role_change and (kind != "device" or request["role"] not in ROLES))):
        raise ValueError("invalid administrator change")
    with management_lock(root, uid):
        selected = inspect({"action": "inventory", "address": request["address"],
                            "method": request["method"]}, root, uid, subject=(kind, ident),
                           role_change=role_change)
        if selected.get("revision") != revision or len(selected["entries"]) != 1:
            return {"state": "conflict"}
        entry = selected["entries"][0]
        if role_change and entry["role"] == request["role"]:
            return {"state": "conflict"}
        helper = checked_helper(root, uid)
        payload = {"schema": 1, "expected_revision": revision, "object_id": selected["object"]}
        if role_change:
            payload.update(operation="grants.update", grant_id=entry["grant_id"],
                           role=request["role"], scope=entry["scope"])
        else:
            payload["operation"], field = {
                "device": ("devices.revoke", "device_id"),
                "invitation": ("invitations.revoke", "invitation_id"),
            }[kind]
            payload[field] = ident
        result = dispatch([str(helper)], input=json.dumps(payload).encode(), capture_output=True,
                          timeout=16, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
        if result.returncode or len(result.stdout) > 1024:
            return {"state": "unavailable"}
        response = json.loads(result.stdout)
        receipt = response.get("result", {})
        state = "updated" if role_change else "revoked"
        if (response.get("ok") is not True or receipt.get("schema") != 1
                or receipt.get(state) is not True or type(receipt.get("revision")) is not int
                or receipt["revision"] <= revision):
            return {"state": "unavailable"}
        return {"state": state}


def main():
    os.umask(0o077)
    try:
        if os.geteuid() != 0:
            raise ValueError("owner session required")
        data = sys.stdin.buffer.read(1537)
        if len(data) > 1536:
            raise ValueError("oversized status request")
        request = json.loads(data)
        action = request.get("action")
        if action == "issue":
            result = issue_invitation(request)
        elif action == "binding":
            target = request.pop("target")
            result = inspect(request, target=target)
        elif action in ("revoke", "role"):
            result = change_credential(request)
        else:
            result = inspect(request)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, sqlite3.Error,
            subprocess.SubprocessError):
        result = {"state": "unavailable"}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
