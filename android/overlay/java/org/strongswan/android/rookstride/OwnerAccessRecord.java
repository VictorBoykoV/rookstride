package org.strongswan.android.rookstride;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONObject;
import org.json.JSONArray;
import org.json.JSONTokener;

/** Portable passphrase-protected SSH records for existing VPNs. */
public final class OwnerAccessRecord {
    public static final int MAX_BYTES = 128 * 1024;
    public static final int MAX_SETUPS = 16;
    private static final String SINGLE = "rookstride.ssh.server-record.v1";
    private static final String PAIR = "rookstride.ssh.pair-record.v1";
    private static final String WORKSPACE = "rookstride.owner-access.v1";

    public final String label;
    public final Gateway entry;
    public final Gateway exit;

    private OwnerAccessRecord(String label, Gateway entry, Gateway exit) {
        this.label = label;
        this.entry = entry;
        this.exit = exit;
    }

    public static OwnerAccessRecord unlock(byte[] file, char[] passphrase) throws IOException {
        List<OwnerAccessRecord> setups = unlockAll(file, passphrase);
        if (setups.size() != 1) throw new IOException("Choose one of the saved VPN setups.");
        return setups.get(0);
    }

    public static List<OwnerAccessRecord> unlockAll(byte[] file, char[] passphrase) throws IOException {
        if (file == null || file.length > MAX_BYTES || passphrase.length < 12 || passphrase.length > 128) {
            throw new IOException("Check the owner-access file and its passphrase.");
        }
        byte[] key = null;
        byte[] plaintext = null;
        PBEKeySpec keySpec = null;
        try {
            JSONObject envelope = object(file);
            String format = string(envelope, "format");
            if (envelope.length() != 4 || !(SINGLE.equals(format) || PAIR.equals(format) || WORKSPACE.equals(format))) {
                throw new IOException();
            }
            byte[] salt = base64(envelope, "salt", 16, 16);
            byte[] nonce = base64(envelope, "iv", 12, 12);
            byte[] ciphertext = base64(envelope, "data", 17, MAX_BYTES);
            keySpec = new PBEKeySpec(passphrase, salt, 600_000, 256);
            key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(keySpec).getEncoded();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(format.getBytes(StandardCharsets.UTF_8));
            plaintext = cipher.doFinal(ciphertext);
            JSONObject records = object(plaintext);
            if (WORKSPACE.equals(format)) return readWorkspace(records);
            if (SINGLE.equals(format)) {
                Gateway server = readMember(records);
                return Collections.singletonList(new OwnerAccessRecord(server.get("host"), server, null));
            }
            if (records.length() != 2) throw new IOException();
            Gateway entry = readMember(records.getJSONObject("entry"));
            Gateway exit = readMember(records.getJSONObject("exit"));
            if (entry.get("host").equals(exit.get("host"))) throw new IOException();
            return Collections.singletonList(new OwnerAccessRecord(entry.get("host"), entry, exit));
        } catch (Exception invalid) {
            throw new IOException("Could not unlock this owner-access file. Check the file and its passphrase.");
        } finally {
            if (keySpec != null) keySpec.clearPassword();
            if (key != null) Arrays.fill(key, (byte) 0);
            if (plaintext != null) Arrays.fill(plaintext, (byte) 0);
        }
    }

    public static byte[] lock(List<Gateway> setups, boolean includePasswords, char[] passphrase) throws IOException {
        if (passphrase.length < 12 || passphrase.length > 128) throw new IOException("Use a passphrase of 12–128 characters.");
        byte[] key = null;
        byte[] plaintext = null;
        PBEKeySpec spec = null;
        try {
            JSONArray servers = new JSONArray(), records = new JSONArray();
            for (Gateway server : setups) {
                String name = server.isPair() ? server.get("name") : ServerProtocols.name(server);
                JSONObject setup = new JSONObject().put("label", validLabel(name) ? name : server.get("host"));
                setup.put("entry", servers.length());
                servers.put(writeMember(server, includePasswords, passphrase));
                if (server.isPair()) {
                    setup.put("exit", servers.length());
                    servers.put(writeMember(server.exit, includePasswords, passphrase));
                }
                records.put(setup);
            }
            JSONObject workspace = new JSONObject().put("servers", servers).put("setups", records);
            readWorkspace(workspace);
            byte[] salt = new byte[16], nonce = new byte[12];
            SecureRandom random = new SecureRandom();
            random.nextBytes(salt);
            random.nextBytes(nonce);
            spec = new PBEKeySpec(passphrase, salt, 600_000, 256);
            key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(WORKSPACE.getBytes(StandardCharsets.UTF_8));
            plaintext = workspace.toString().getBytes(StandardCharsets.UTF_8);
            Base64.Encoder encoding = Base64.getEncoder();
            byte[] file = new JSONObject().put("format", WORKSPACE).put("salt", encoding.encodeToString(salt))
                .put("iv", encoding.encodeToString(nonce)).put("data", encoding.encodeToString(cipher.doFinal(plaintext)))
                .toString().getBytes(StandardCharsets.UTF_8);
            if (file.length > MAX_BYTES) throw new IOException();
            return file;
        } catch (Exception invalid) {
            throw new IOException("Could not save owner access. Check the saved SSH identities and choose a separate file passphrase.");
        } finally {
            if (spec != null) spec.clearPassword();
            if (key != null) Arrays.fill(key, (byte) 0);
            if (plaintext != null) Arrays.fill(plaintext, (byte) 0);
        }
    }

    private static JSONObject writeMember(Gateway node, boolean includePassword, char[] passphrase) throws Exception {
        if (node.data.optBoolean("clientOnly") || node.data.optBoolean("adminAccess")) throw new IOException();
        String type = node.get("sshKeyType");
        boolean ecdsa = "ecdsa-sha2-nistp256".equals(type);
        if (!ecdsa && !type.isEmpty() && !"ssh-ed25519".equals(type)) throw new IOException();
        JSONObject server = new JSONObject().put("version", ecdsa ? 2 : 1).put("address", node.get("host"))
            .put("sshPort", node.port()).put("fingerprint", node.get("fingerprint"));
        if (ecdsa) server.put("keyType", type);
        if (!node.get("admin").isEmpty() && !"root".equals(node.get("admin"))) server.put("sshUser", node.get("admin"));
        JSONObject record = new JSONObject().put("server", server);
        if (includePassword && !node.sshPassword.isEmpty()) {
            char[] existing = node.sshPassword.toCharArray();
            try {
                if (Arrays.equals(existing, passphrase)) throw new IOException();
            } finally {
                Arrays.fill(existing, '\0');
            }
            record.put("password", node.sshPassword);
        }
        return record;
    }

    private static boolean validLabel(String label) {
        return !label.trim().isEmpty() && label.codePointCount(0, label.length()) <= 80 &&
            label.codePoints().noneMatch(code -> Character.isISOControl(code) || Character.getType(code) == Character.FORMAT ||
                Character.getType(code) == Character.SURROGATE);
    }

    private static int member(JSONObject setup, String field, int count, Set<Integer> used) throws Exception {
        Object index = setup.get(field);
        if (!(index instanceof Integer) || (int) index < 0 || (int) index >= count || !used.add((int) index))
            throw new IOException();
        return (int) index;
    }

    private static List<OwnerAccessRecord> readWorkspace(JSONObject workspace) throws Exception {
        JSONArray servers = workspace.getJSONArray("servers"), setups = workspace.getJSONArray("setups");
        if (workspace.length() != 2 || setups.length() < 1 || setups.length() > MAX_SETUPS || servers.length() > 2 * MAX_SETUPS)
            throw new IOException();
        ArrayList<Gateway> nodes = new ArrayList<>();
        Set<String> addresses = new HashSet<>();
        for (int i = 0; i < servers.length(); i++) {
            Gateway node = readMember(servers.getJSONObject(i));
            if (!addresses.add(node.get("host"))) throw new IOException();
            nodes.add(node);
        }
        ArrayList<OwnerAccessRecord> result = new ArrayList<>();
        Set<Integer> used = new HashSet<>();
        for (int i = 0; i < setups.length(); i++) {
            JSONObject setup = setups.getJSONObject(i);
            String label = string(setup, "label");
            boolean pair = setup.has("exit");
            if (setup.length() != (pair ? 3 : 2) || !validLabel(label)) throw new IOException();
            Gateway entry = nodes.get(member(setup, "entry", nodes.size(), used));
            Gateway exit = pair ? nodes.get(member(setup, "exit", nodes.size(), used)) : null;
            entry.set("name", label);
            result.add(new OwnerAccessRecord(label, entry, exit));
        }
        if (used.size() != nodes.size()) throw new IOException();
        return result;
    }

    private static JSONObject object(byte[] bytes) throws Exception {
        JSONTokener tokens = new JSONTokener(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString());
        Object value = tokens.nextValue();
        if (!(value instanceof JSONObject) || tokens.nextClean() != 0) throw new IOException();
        return (JSONObject) value;
    }

    private static String string(JSONObject object, String field) throws Exception {
        Object value = object.get(field);
        if (!(value instanceof String)) throw new IOException();
        return (String) value;
    }

    private static byte[] base64(JSONObject object, String field, int min, int max) throws Exception {
        String value = string(object, field);
        byte[] bytes = Base64.getDecoder().decode(value);
        if (bytes.length < min || bytes.length > max || !Base64.getEncoder().encodeToString(bytes).equals(value)) {
            throw new IOException();
        }
        return bytes;
    }

    private static Gateway readMember(JSONObject record) throws Exception {
        if (record.length() != (record.has("password") ? 2 : 1)) throw new IOException();
        JSONObject server = record.getJSONObject("server");
        String password = record.has("password") ? string(record, "password") : "";
        String address = string(server, "address");
        String fingerprint = string(server, "fingerprint");
        String user = server.has("sshUser") ? string(server, "sshUser") : "root";
        Object version = server.get("version");
        Object port = server.get("sshPort");
        boolean ecdsa = Integer.valueOf(2).equals(version);
        if ((!ecdsa && !Integer.valueOf(1).equals(version))
            || server.length() != 4 + (ecdsa ? 1 : 0) + (server.has("sshUser") ? 1 : 0)
            || ecdsa && !"ecdsa-sha2-nistp256".equals(string(server, "keyType"))
            || !(port instanceof Integer) || !InputRules.port((int) port)
            || !address.matches("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}")
            || !fingerprint.matches("SHA256:[A-Za-z0-9+/]{43}")
            || !user.matches("[A-Za-z_][A-Za-z0-9_.-]{0,63}")
            || record.has("password") && (password.isEmpty() || password.getBytes(StandardCharsets.UTF_8).length > 512)) {
            throw new IOException();
        }
        for (String octet : address.split("\\.")) if (Integer.parseInt(octet) > 255) throw new IOException();

        Gateway node = new Gateway();
        node.set("host", address);
        node.set("name", address);
        node.set("admin", user);
        node.set("fingerprint", fingerprint);
        node.set("sshKeyType", ecdsa ? "ecdsa-sha2-nistp256" : "ssh-ed25519");
        node.data.put("port", port);
        node.sshPassword = password;
        return node;
    }

    /** Merges verified SSH access while preserving local profiles and pair identity. */
    public static Gateway mergeVerified(ArrayList<Gateway> catalog, List<Gateway> verified) throws Exception {
        for (Gateway target : verified) {
            for (Gateway old : catalog) {
                checkSavedPin(old, target);
                checkSavedPin(old.exit, target);
                if (target.isPair()) {
                    checkSavedPin(old, target.exit);
                    checkSavedPin(old.exit, target.exit);
                }
            }
        }
        Gateway first = null;
        for (Gateway target : verified) {
            Gateway saved = null;
            for (int index = 0; index < catalog.size(); index++) {
                Gateway old = catalog.get(index);
                if (old.data.optBoolean("clientOnly") || old.data.optBoolean("adminAccess")) continue;
                if (target.isPair() && old.isPair() && target.get("pairId").equals(old.get("pairId"))) {
                    if (!sameLogin(old, target) || !sameLogin(old.exit, target.exit)) {
                        throw new IOException("This Double VPN is already saved with different server details. Review it in Servers.");
                    }
                } else if (target.isPair() || old.isPair() || !sameLogin(old, target)
                    || !old.get("protocol").equals(target.get("protocol"))) {
                    continue;
                }
                saved = new Gateway(old.persisted());
                saved.data.remove("pairExit");
                applyLogin(saved, old, target);
                if (saved.isPair()) applyLogin(saved.exit, old.exit, target.exit);
                catalog.set(index, saved);
                break;
            }
            if (saved == null) {
                saved = target;
                catalog.add(saved);
            }
            if (first == null) first = saved;
        }
        return first;
    }

    private static boolean sameLogin(Gateway a, Gateway b) {
        return ServerIdentityPins.sameEndpoint(a, b) && a.get("fingerprint").equals(b.get("fingerprint"))
            && a.get("admin").equals(b.get("admin"));
    }

    private static void checkSavedPin(Gateway saved, Gateway incoming) throws IOException {
        if (saved != null && !saved.data.optBoolean("clientOnly") && ServerIdentityPins.sameEndpoint(saved, incoming)
            && !saved.get("fingerprint").isEmpty() && !saved.get("fingerprint").equals(incoming.get("fingerprint"))) {
            throw new IOException("The saved SSH identity changed during import. Review the server identity before proceeding.");
        }
    }

    private static void applyLogin(Gateway saved, Gateway old, Gateway target) throws Exception {
        saved.sshPassword = target.sshPassword;
        saved.privateKey = "";
        saved.vpnPassword = old.vpnPassword;
        saved.data.remove("sshPassword");
        saved.data.remove("privateKey");
        saved.data.remove("vpnPassword");
        saved.set("sshKeyType", target.get("sshKeyType"));
        if (target.data.has("probe")) {
            saved.data.put("probe", target.data.getJSONObject("probe"));
            saved.data.put("checkedAt", target.data.getLong("checkedAt"));
            saved.set("machine", target.get("machine"));
        }
        saved.data.put("remember", target.remember()).put("saveAccessChosen", true);
    }
}
