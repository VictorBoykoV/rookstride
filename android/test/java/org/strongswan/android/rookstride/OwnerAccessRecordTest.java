package org.strongswan.android.rookstride;

import static org.junit.Assert.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.json.JSONObject;
import org.junit.Test;

public class OwnerAccessRecordTest {
    // Created by browser-record-file.ts with documentation addresses and synthetic passwords.
    private static final String SINGLE = "{\"format\":\"rookstride.ssh.server-record.v1\",\"salt\":\"eAX/77DNeuXPGDhevPfrNw==\",\"iv\":\"0olgH1+8++PfMq7T\",\"data\":\"eCtK5HeLz/reWB13DCzI46977RwS7trfyuiS/sGzjaMZHuAj3VShZ0OheNHuuxgEf2fTW7kP7TmgyPfoB6tZRljecox+G+QrmN0oFtwyzH37L+/2tFmTApAwz8gsdROEtdhrHBEeeObNZFHOY+f542aTKTnrsod0nRCZePjfDD9GXPTqBNDMLpCYhsCP8N/UD7GqTCC1l3nt1EArNWqyRjVxKFX3RsWiMA==\"}";
    private static final String PAIR = "{\"format\":\"rookstride.ssh.pair-record.v1\",\"salt\":\"nw3H1kQuvq8+OmjblRB0NQ==\",\"iv\":\"cV1InClzqfRKLwSu\",\"data\":\"J7T7wwyHvYihfxu6Fd00eBcpn89w7UNX5YzZUKboz8S+6oyRsmQ5kygnk4x7fu3JvVyDKimBB83N7MPpJ2GMDJEZQWF7bwYVGza4QJn5Q3Wwh/EQF78ymnmtovsAw6AqITrpIAaK4gKiikO9JzvLTFqdyb/s04lqvb1du6gfIHCEm9nDyn9eLxGya0Fbf5DdQ/WRLGG7Nbxk89MfcikvofQF4UC44aWnpBgEedHBczooE0HmXq35AVMuALs6Fj0lI/4G0nX5p+wcRbDiN2ltzDJRDmMZSR1VyOhYTPp6PHqdljY4QtNToaHjA6qeZZIv2eUx1EYddkQoLMsKHbqOOt7rpv0bFyWf5QTXSpl1BOZe8eXcycC6U8Tg/uiE7v8jAxEPdXwrRix9TdPBvn4s77cDVEl48wu/hqLECL3tM49pgoUWAVUfZssK3DW7hynsYsvMh5q3uP/Mgngf63XHiXVsb0HmGsIR/dKGkkgOc87KDKN9WpjHgNTUa1szqaymy19ZzrPitk9s2NqHzhz5QHCpEoo6fcA=\"}";
    private static final String PHRASE = "sample private record 🔐";

    private OwnerAccessRecord open(String file) throws Exception {
        return OwnerAccessRecord.unlock(file.getBytes(StandardCharsets.UTF_8), PHRASE.toCharArray());
    }

    @Test public void acceptsSingleAndPairBrowserFilesIncludingUnicode() throws Exception {
        OwnerAccessRecord single = open(SINGLE);
        assertNull(single.exit);
        assertEquals("192.0.2.20", single.entry.get("host"));
        assertEquals("root", single.entry.get("admin"));
        assertEquals("ssh-ed25519", single.entry.get("sshKeyType"));
        assertFalse(single.entry.persisted().has("sshPassword"));

        OwnerAccessRecord pair = open(PAIR);
        assertEquals(single.entry.get("fingerprint"), pair.entry.get("fingerprint"));
        assertEquals("198.51.100.20", pair.exit.get("host"));
        assertEquals(2222, pair.exit.port());
        assertEquals("example-admin", pair.exit.get("admin"));
        assertEquals("ecdsa-sha2-nistp256", pair.exit.get("sshKeyType"));
        assertEquals("sample exit 🔒", pair.exit.sshPassword);
    }

    @Test public void rejectsWrongPassphraseTamperingAndOtherFilePurposes() throws Exception {
        try {
            OwnerAccessRecord.unlock(SINGLE.getBytes(StandardCharsets.UTF_8), "incorrect passphrase".toCharArray());
            fail();
        } catch (IOException expected) {
            assertFalse(expected.getMessage().contains("sample entry"));
        }
        JSONObject corrupt = new JSONObject(PAIR);
        corrupt.put("format", "rookstride.ssh.server-record.v1");
        assertThrows(IOException.class, () -> open(corrupt.toString()));
        assertThrows(IOException.class, () -> open("{\"format\":\"rookstride.admin.invitation\"}"));
        assertThrows(IOException.class, () -> open(PAIR + "{}"));
    }

    @Test public void canSaveSeveralSetupsWithOrWithoutSshPasswords() throws Exception {
        Gateway single = open(SINGLE).entry;
        OwnerAccessRecord pair = open(PAIR);
        pair.entry.set("host", "192.0.2.45");
        pair.entry.exit = pair.exit;
        List<Gateway> setups = Arrays.asList(single, pair.entry);
        byte[] protectedFile = OwnerAccessRecord.lock(setups, true, PHRASE.toCharArray());
        List<OwnerAccessRecord> opened = OwnerAccessRecord.unlockAll(protectedFile, PHRASE.toCharArray());
        assertEquals(2, opened.size());
        assertEquals("sample entry", opened.get(0).entry.sshPassword);
        assertEquals("sample exit 🔒", opened.get(1).exit.sshPassword);
        assertEquals(2222, opened.get(1).exit.port());
        byte[] redacted = OwnerAccessRecord.lock(setups, false, PHRASE.toCharArray());
        opened = OwnerAccessRecord.unlockAll(redacted, PHRASE.toCharArray());
        assertEquals("", opened.get(0).entry.sshPassword);
        assertEquals("", opened.get(1).exit.sshPassword);
        assertThrows(IOException.class, () -> OwnerAccessRecord.lock(Arrays.asList(single, single), true, PHRASE.toCharArray()));
    }

    @Test public void reimportUpdatesOnlyOwnerCredentialsAndRetainsTheLocalVpnProfile() throws Exception {
        Gateway existing = open(SINGLE).entry;
        existing.set("protocol", "awg");
        existing.set("name", "Saved name");
        existing.set("profileUuid", "saved-device-profile");
        existing.sshPassword = "old sample";
        existing.data.put("remember", true);
        Gateway updated = open(SINGLE).entry;
        updated.set("protocol", "awg");
        ArrayList<Gateway> catalog = new ArrayList<>(Collections.singletonList(existing));
        Gateway selected = OwnerAccessRecord.mergeVerified(catalog, Collections.singletonList(updated));
        assertEquals(1, catalog.size());
        assertEquals(existing.get("id"), selected.get("id"));
        assertEquals("Saved name", selected.get("name"));
        assertEquals("saved-device-profile", selected.get("profileUuid"));
        assertEquals("sample entry", selected.sshPassword);
        assertFalse(selected.persisted().has("sshPassword"));
        assertEquals("old sample", existing.sshPassword);
    }

    @Test public void aSavedPairWithDifferentEndpointsNeedsAnExplicitReview() throws Exception {
        OwnerAccessRecord file = open(PAIR);
        file.entry.exit = file.exit;
        file.entry.set("pairId", "00000000000000000000000000000001");
        OwnerAccessRecord other = open(PAIR);
        other.entry.exit = other.exit;
        other.entry.set("pairId", file.entry.get("pairId"));
        other.exit.set("host", "198.51.100.21");
        ArrayList<Gateway> catalog = new ArrayList<>(Collections.singletonList(other.entry));
        assertThrows(IOException.class, () -> OwnerAccessRecord.mergeVerified(catalog, Collections.singletonList(file.entry)));
        assertSame(other.entry, catalog.get(0));
    }

    @Test public void refusesToOverwriteAChangedHostPin() throws Exception {
        Gateway saved = open(SINGLE).entry;
        Gateway incoming = open(SINGLE).entry;
        saved.set("fingerprint", "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
        ArrayList<Gateway> catalog = new ArrayList<>(Collections.singletonList(saved));
        assertThrows(IOException.class, () -> OwnerAccessRecord.mergeVerified(catalog, Collections.singletonList(incoming)));
        assertSame(saved, catalog.get(0));
    }
}
