package org.strongswan.android.rookstride;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.*;
import static androidx.test.espresso.matcher.ViewMatchers.*;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.*;

import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.BySelector;
import androidx.test.uiautomator.Direction;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.Until;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import org.json.JSONObject;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.strongswan.android.rookstride.engine.NativeVpn;
import org.strongswan.android.ui.RookstrideActivity;

@RunWith(AndroidJUnit4.class)
public final class OwnerAccessImportUiIntegrationTest {
    private final UiDevice device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation());
    private static final String PHRASE = "sample private record 🔐";

    private UiObject2 visible(BySelector target) {
        UiObject2 result = device.wait(Until.findObject(target), 20_000);
        assertNotNull("The expected import control did not appear: " + target, result);
        return result;
    }

    private void choose(String file, boolean alreadySaved) {
        onView(withContentDescription("VPNs")).perform(click());
        if (alreadySaved) onView(withText("Add VPN")).perform(scrollTo(), click());
        onView(withText("Open owner access")).perform(scrollTo(), click());
        chooseDocument(file);
        UiObject2 unlock = device.wait(Until.findObject(By.text("Unlock owner access")), 15_000);
        if (unlock == null) {
            ArrayList<String> shown = new ArrayList<>();
            for (UiObject2 label : device.findObjects(By.clazz("android.widget.TextView"))) {
                if (label.getText() != null) shown.add(label.getText());
            }
            fail("The fixture document did not open: " + shown);
        }
    }

    private void chooseDocument(String file) {
        visible(By.pkg("com.android.documentsui"));
        UiObject2 roots = device.findObject(By.desc("Show roots"));
        if (device.findObject(By.text(file)) == null && roots != null) {
            roots.click();
            BySelector drawer = By.res("com.android.documentsui", "drawer_roots");
            UiObject2 downloads = visible(drawer.hasDescendant(By.text("Downloads"))).findObject(By.text("Downloads"));
            assertNotNull(downloads);
            downloads.click();
            assertTrue(Boolean.TRUE.equals(device.wait(Until.gone(drawer), 10_000)));
        }
        for (int attempt = 0; attempt < 2; ++attempt) {
            device.waitForIdle(1500);
            if (device.findObject(By.text(file)) == null) {
                UiObject2 files = device.findObject(By.scrollable(true));
                if (files != null) files.scrollUntil(Direction.DOWN, Until.findObject(By.text(file)));
            }
            visible(By.text(file)).click();
            if (Boolean.TRUE.equals(device.wait(Until.gone(By.pkg("com.android.documentsui")), 5000))) return;
        }
        fail("The system document picker did not return the reviewed file");
    }

    private void enterPassphrase(String passphrase) {
        onView(withTagValue(is((Object) "Record passphrase"))).perform(replaceText(passphrase), closeSoftKeyboard());
        onView(withText("Unlock")).perform(click());
    }

    @Test public void opensSingleVpnAndRejectsAChangedPin() throws Exception {
        Assume.assumeTrue("true".equals(InstrumentationRegistry.getArguments().getString("ownerAccessLab")));
        Vault vault = new Vault(InstrumentationRegistry.getInstrumentation().getTargetContext());
        assertTrue("Use a fresh disposable Android installation", vault.read().isEmpty());
        try (ActivityScenario<RookstrideActivity> scenario = ActivityScenario.launch(RookstrideActivity.class)) {
            choose("rookstride-lab-single.json", false);
            enterPassphrase("incorrect sample passphrase");
            visible(By.res("android:id/button1").enabled(true));
            assertTrue(vault.read().isEmpty());
            enterPassphrase(PHRASE);
            visible(By.text("Open existing VPN as owner"));
            assertTrue(vault.read().isEmpty());
            onView(withText("Verify and open")).perform(click());
            visible(By.text("VPN protocols"));
            ArrayList<Gateway> records = vault.read();
            assertEquals(1, records.size());
            assertEquals("awg", records.get(0).get("protocol"));
            String single = records.get(0).get("id");

            choose("rookstride-lab-changed.json", true);
            enterPassphrase(PHRASE);
            visible(By.text("Open existing VPN as owner"));
            onView(withText("Verify and open")).perform(click());
            visible(By.text("Action needs attention"));
            onView(withText("Close")).perform(click());
            assertEquals(single, vault.read().get(0).get("id"));
        }
    }

    @Test public void opensDoubleVpnWithBothPinnedMembers() throws Exception {
        Assume.assumeTrue("true".equals(InstrumentationRegistry.getArguments().getString("ownerAccessLab")));
        Vault vault = new Vault(InstrumentationRegistry.getInstrumentation().getTargetContext());
        assertTrue("Use a fresh disposable Android installation", vault.read().isEmpty());
        try (ActivityScenario<RookstrideActivity> scenario = ActivityScenario.launch(RookstrideActivity.class)) {
            choose("rookstride-lab-pair.rookaccess", false);
            enterPassphrase(PHRASE);
            visible(By.text("Open existing VPN as owner"));
            onView(withText("Verify and open")).perform(click());
            long until = android.os.SystemClock.elapsedRealtime() + 90_000;
            ArrayList<Gateway> records;
            do {
                records = vault.read();
                if (records.size() == 1) break;
                if (device.findObject(By.text("Action needs attention")) != null) {
                    StringBuilder error = new StringBuilder();
                    for (UiObject2 label : device.findObjects(By.clazz("android.widget.TextView"))) {
                        if (label.getText() != null) error.append(label.getText()).append('\n');
                    }
                    fail("Double VPN verification failed in the disposable fixture\n" + error);
                }
                Thread.sleep(150);
            } while (android.os.SystemClock.elapsedRealtime() < until);
            assertEquals(1, records.size());
            assertTrue(records.get(0).isPair());
            assertTrue(records.get(0).data.optBoolean("pairReady"));
            assertEquals("ecdsa-sha2-nistp256", records.get(0).exit.get("sshKeyType"));
        }
    }

    @Test public void verifiesSeveralVpssAndExportsTheSameWorkspaceFormat() throws Exception {
        Assume.assumeTrue("true".equals(InstrumentationRegistry.getArguments().getString("ownerAccessLab")));
        Vault vault = new Vault(InstrumentationRegistry.getInstrumentation().getTargetContext());
        assertTrue(vault.read().isEmpty());
        try (ActivityScenario<RookstrideActivity> scenario = ActivityScenario.launch(RookstrideActivity.class)) {
            choose("rookstride-lab-workspace.rookaccess", false);
            enterPassphrase(PHRASE);
            visible(By.text("Open existing VPN as owner"));
            onView(withText("First VPS · Single VPN")).perform(scrollTo(), click());
            onView(withText("Second VPS · Single VPN")).perform(scrollTo(), click());
            onView(withText("Offline VPS · Single VPN")).perform(scrollTo(), click());
            onView(withText("Verify and open")).perform(click());
            assertNotNull("The unavailable VPS should be reported after checking both reachable VPSs",
                device.wait(Until.findObject(By.text("Some VPNs could not be opened")), 90_000));
            onView(withText("Done")).perform(click());
            assertEquals(3, vault.read().size());
            assertTrue(vault.read().stream().noneMatch(item -> "127.0.0.2".equals(item.get("host"))));
            onView(withContentDescription("Servers")).perform(click());
            onView(withText("Save owner access")).perform(scrollTo(), click());
            onView(withText("First VPS · 127.0.0.1")).perform(scrollTo(), click());
            onView(withText("Second VPS · 10.0.2.2")).perform(scrollTo(), click());
            onView(withTagValue(is((Object) "File passphrase"))).perform(replaceText(PHRASE), closeSoftKeyboard());
            onView(withTagValue(is((Object) "Repeat file passphrase"))).perform(replaceText(PHRASE), closeSoftKeyboard());
            onView(withText("Save file")).perform(click());
            visible(By.pkg("com.android.documentsui"));
            visible(By.text(java.util.regex.Pattern.compile("(?i)^save$"))).click();
            assertTrue(Boolean.TRUE.equals(device.wait(Until.gone(By.pkg("com.android.documentsui")), 15_000)));
        }
    }

    @Test public void importsProviderWorkspaceAndCreatesTestUser() throws Exception {
        Assume.assumeTrue("true".equals(InstrumentationRegistry.getArguments().getString("ownerAccessProviderLab")));
        android.content.Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        File input = new File(context.getFilesDir(), "owner-access-provider-lab.txt");
        ArrayList<String> lines = new ArrayList<>(Files.readAllLines(input.toPath(), StandardCharsets.UTF_8));
        assertEquals(2, lines.size());
        assertTrue("Use a unique disposable VPN account", lines.get(1).matches("ownerqa-[a-f0-9]{8}"));
        Vault vault = new Vault(context);
        assertTrue("Use an empty test installation", vault.read().isEmpty());
        try (ActivityScenario<RookstrideActivity> scenario = ActivityScenario.launch(RookstrideActivity.class)) {
            choose("provider-owner.rookaccess", false);
            enterPassphrase(lines.get(0));
            visible(By.text("Open existing VPN as owner"));
            UiObject2 remember = visible(By.text("Save server access on this phone"));
            if (!remember.isChecked()) remember.click();
            onView(withText("Verify and open")).perform(click());
            assertNotNull("Provider verification did not complete",
                device.wait(Until.findObject(By.text("VPN protocols")), 90_000));
            ArrayList<Gateway> records = vault.read();
            assertEquals(2, records.size());
            assertTrue(records.stream().anyMatch(item -> "awg".equals(item.get("protocol"))));
            assertTrue(records.stream().anyMatch(item -> "openvpn".equals(item.get("protocol"))));
            onView(withContentDescription("Settings for " + SingleProtocols.AWG.title)).perform(scrollTo(), click());
            assertNotNull("AmneziaWG did not finish refreshing its live management state",
                device.wait(Until.findObject(By.desc("VPN users").enabled(true)), 90_000));
            onView(withContentDescription("VPN users")).perform(scrollTo(), click());
            assertNotNull("The account roster did not finish loading",
                device.wait(Until.findObject(By.text("Add new user").enabled(true)), 90_000));
            onView(withText("Add new user")).perform(scrollTo(), click());
            onView(withTagValue(is((Object) "Device name"))).perform(scrollTo(), replaceText(lines.get(1)), closeSoftKeyboard());
            onView(withText("Create user")).perform(click());
            assertNotNull("The provider did not confirm the Android-created account",
                device.wait(Until.findObject(By.text("Share connection")), 90_000));
        }
    }

    @Test public void importsBrowserBundleAsVpnAccessOnly() throws Exception {
        Assume.assumeTrue("true".equals(InstrumentationRegistry.getArguments().getString("ownerAccessProviderLab")));
        android.content.Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        Vault vault = new Vault(context);
        assertTrue("Use an empty test installation", vault.read().isEmpty());
        try (ActivityScenario<RookstrideActivity> scenario = ActivityScenario.launch(RookstrideActivity.class)) {
            onView(withContentDescription("VPNs")).perform(click());
            onView(withText("Import a VPN")).perform(scrollTo(), click());
            onView(withText("Rookstride connection collection")).perform(scrollTo(), click());
            chooseDocument("provider-connections.rookbundle");
            visible(By.text("Import VPN connections"));
            onView(withText("Import all")).perform(click());
            long until = android.os.SystemClock.elapsedRealtime() + 20_000;
            ArrayList<Gateway> records;
            do {
                records = vault.read();
                if (records.size() == 2) break;
                Thread.sleep(150);
            } while (android.os.SystemClock.elapsedRealtime() < until);
            assertEquals(2, records.size());
            assertTrue(records.stream().anyMatch(item -> "awg".equals(item.get("protocol"))));
            assertTrue(records.stream().anyMatch(item -> "openvpn".equals(item.get("protocol"))));
            assertTrue(records.stream().allMatch(item -> item.data.optBoolean("clientOnly") &&
                !item.data.optBoolean("adminAccess") && item.sshPassword.isEmpty() && item.privateKey.isEmpty()));
            if ("true".equals(InstrumentationRegistry.getArguments().getString("ownerAccessCrossServerBundle")))
                assertEquals(2, records.stream().map(item -> item.get("host")).distinct().count());
            if ("true".equals(InstrumentationRegistry.getArguments().getString("ownerAccessTrafficProbe"))) {
                visible(By.text("VPN connections added"));
                onView(withText("Done")).perform(click());
                for (Gateway record : records) verifyImportedConnection(context, record);
            }
        }
    }

    private void verifyImportedConnection(android.content.Context context, Gateway record) throws Exception {
        String protocol = record.get("protocol");
        onView(withContentDescription("VPNs")).perform(click());
        String settings = record.isPair() ? "Open Double VPN settings" : "Open " + record.get("name");
        onView(withContentDescription(settings)).perform(scrollTo(), click());
        try {
            onView(allOf(withText("Connect"), isDescendantOfA(withTagValue(is((Object) "connection-controls")))))
                .perform(scrollTo(), click());
            if (record.isPair()) {
                visible(By.text("VPN on this phone"));
                onView(withTagValue(is((Object) "VPN login"))).perform(replaceText("admin"), closeSoftKeyboard());
                onView(withText("Get profile")).perform(click());
            }
            UiObject2 background = device.wait(Until.findObject(By.text("Connect now")), record.isPair() ? 45_000 : 5000);
            if (background != null) background.click();
            UiObject2 consent = device.wait(Until.findObject(By.pkg("com.android.vpndialogs").res("android:id/button1")), 5000);
            if (consent != null) consent.click();
            NativePairIntegrationTest.connected(context, record);
            JSONObject check = NativePairIntegrationTest.probe(context, false, "");
            assertTrue("HTTPS traffic failed for " + protocol + " at " + check.optString("phase"), check.optBoolean("ok"));
            assertTrue("The separate test app did not use the VPN for " + protocol, check.optBoolean("vpnTransport"));
            String exit = record.isPair() ? record.exit.get("host") : record.get("host");
            assertTrue("Unexpected IPv4 exit for " + protocol, exit.equals(check.optString("ipv4Exit")));
            if (record.isPair()) {
                assertTrue("The pair's DNS filter did not block the test domain", check.optBoolean("dnsBlocked"));
                assertFalse("The IPv6 probe bypassed the pair", check.optBoolean("ipv6Reachable"));
                verifyBridgeOutage(context, record);
            }
        } finally {
            NativeVpn.disconnect(context, protocol);
            long until = android.os.SystemClock.elapsedRealtime() + 20_000;
            while (NativeVpn.isActive(NativeVpn.status(context, protocol).state) && android.os.SystemClock.elapsedRealtime() < until)
                Thread.sleep(150);
            assertFalse("The test connection is still active", NativeVpn.isActive(NativeVpn.status(context, protocol).state));
        }
    }

    private void verifyBridgeOutage(android.content.Context context, Gateway pair) throws Exception {
        try (Ssh ssh = new Ssh(pair)) {
            assertEquals("0", ssh.execute("id -u", null));
            try {
                ssh.execute("systemctl stop rookstride-pair-bridge", null);
                assertFalse("HTTPS escaped through the entry after the bridge stopped",
                    NativePairIntegrationTest.probe(context, true, "").getBoolean("httpsIpv4Reachable"));
            } finally {
                ssh.execute("systemctl start rookstride-pair-bridge", null);
            }
        }
        for (int attempt = 0; attempt < 5; attempt++) {
            Thread.sleep(3000);
            JSONObject check = NativePairIntegrationTest.probe(context, false, "");
            if (check.optBoolean("ok") && check.optBoolean("vpnTransport") &&
                pair.exit.get("host").equals(check.optString("ipv4Exit"))) return;
        }
        fail("The connection did not recover through the expected exit after bridge restart");
    }

    @Test public void reopensProviderPairAndUsesItsExit() throws Exception {
        Assume.assumeTrue("true".equals(InstrumentationRegistry.getArguments().getString("ownerAccessDisposablePair")));
        android.content.Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        String phrase = new String(Files.readAllBytes(new File(context.getFilesDir(), "owner-access-pair-lab.txt").toPath()), StandardCharsets.UTF_8);
        Vault vault = new Vault(context);
        assertTrue("Use an empty test installation", vault.read().isEmpty());
        try (ActivityScenario<RookstrideActivity> scenario = ActivityScenario.launch(RookstrideActivity.class)) {
            choose("provider-pair.rookaccess", false);
            enterPassphrase(phrase);
            visible(By.text("Open existing VPN as owner"));
            UiObject2 remember = visible(By.text("Save server access on this phone"));
            if (!remember.isChecked()) remember.click();
            onView(withText("Verify and open")).perform(click());
            long until = android.os.SystemClock.elapsedRealtime() + 120_000;
            ArrayList<Gateway> records;
            do {
                records = vault.read();
                if (records.size() == 1) break;
                assertNull("Android could not reopen the verified provider pair",
                    device.findObject(By.text("Action needs attention")));
                Thread.sleep(150);
            } while (android.os.SystemClock.elapsedRealtime() < until);
            assertEquals(1, records.size());
            Gateway pair = records.get(0);
            assertTrue(pair.isPair());
            assertTrue(pair.data.optBoolean("pairReady"));
            verifyImportedConnection(context, pair);
            onView(withContentDescription("Servers")).perform(click());
            onView(withText("Save owner access")).perform(scrollTo(), click());
            saveOwnerAccessCopy(phrase, "provider-pair-return.rookaccess");
        }
    }

    @Test public void reopensAndExportsIndependentProviderWorkspace() throws Exception {
        Assume.assumeTrue("true".equals(InstrumentationRegistry.getArguments().getString("ownerAccessProviderLab")));
        android.content.Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        String phrase = new String(Files.readAllBytes(new File(context.getFilesDir(), "owner-access-independent-lab.txt").toPath()), StandardCharsets.UTF_8);
        Vault vault = new Vault(context);
        assertTrue("Use an empty test installation", vault.read().isEmpty());
        try (ActivityScenario<RookstrideActivity> scenario = ActivityScenario.launch(RookstrideActivity.class)) {
            choose("independent-owner.rookaccess", false);
            enterPassphrase(phrase);
            visible(By.text("Open existing VPN as owner"));
            onView(withText("USA test VPS · Single VPN")).perform(scrollTo(), click());
            onView(withText("Beautiful Maura · Single VPN")).perform(scrollTo(), click());
            onView(withText("Verify and open")).perform(click());
            long until = android.os.SystemClock.elapsedRealtime() + 120_000;
            ArrayList<Gateway> records;
            do {
                records = vault.read();
                if (records.size() == 4) break;
                Thread.sleep(150);
            } while (android.os.SystemClock.elapsedRealtime() < until);
            assertEquals(4, records.size());
            assertEquals(2, ServerProtocols.servers(records).size());
            assertEquals(2, records.stream().filter(node -> "ecdsa-sha2-nistp256".equals(node.get("sshKeyType"))).count());
            onView(withContentDescription("Servers")).perform(click());
            onView(withText("Save owner access")).perform(scrollTo(), click());
            visible(By.text(java.util.regex.Pattern.compile("^USA test VPS · .+"))).click();
            visible(By.text(java.util.regex.Pattern.compile("^Beautiful Maura · .+"))).click();
            saveOwnerAccessCopy(phrase, "independent-return.rookaccess");
        }
    }

    private void saveOwnerAccessCopy(String phrase, String filename) throws Exception {
        onView(withTagValue(is((Object) "File passphrase"))).perform(replaceText(phrase), closeSoftKeyboard());
        onView(withTagValue(is((Object) "Repeat file passphrase"))).perform(replaceText(phrase), closeSoftKeyboard());
        onView(withText("Save file")).perform(click());
        visible(By.pkg("com.android.documentsui"));
        visible(By.clazz("android.widget.EditText")).setText(filename);
        visible(By.text(java.util.regex.Pattern.compile("(?i)^save$"))).click();
        assertTrue(Boolean.TRUE.equals(device.wait(Until.gone(By.pkg("com.android.documentsui")), 15_000)));
    }
}
