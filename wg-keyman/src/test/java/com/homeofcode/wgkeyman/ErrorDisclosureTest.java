package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Base64;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/**
 * What went wrong inside the server (command output, exception text, file paths) belongs in the
 * server's log. The strings the service hands back are shown to whoever made the request.
 */
class ErrorDisclosureTest {

    @TempDir
    Path tempDir;

    private PrintStream originalErr;
    private ByteArrayOutputStream err;

    @BeforeEach
    void captureLog() throws Exception {
        Files.writeString(tempDir.resolve("users.lst"), "5 test@example.com\n10 admin@example.com\n");
        originalErr = System.err;
        err = new ByteArrayOutputStream();
        System.setErr(new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    @AfterEach
    void restoreLog() {
        System.setErr(originalErr);
    }

    private String log() {
        return err.toString(StandardCharsets.UTF_8);
    }

    private static String key(int seed) {
        byte[] bytes = new byte[32];
        java.util.Arrays.fill(bytes, (byte) seed);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private WireguardService service(String syncCommand) {
        Properties p = new Properties();
        p.setProperty("wgmgr.server", "10.0.0.1");
        p.setProperty("wgmgr.network", "10.0.0.0/24");
        p.setProperty("wgmgr.server-endpoint", "vpn.example.com:51820");
        p.setProperty("wgmgr.server-public-key", UsersValidationTest.SERVER_KEY);
        p.setProperty("wgmgr.users-file", tempDir.resolve("users.lst").toString());
        p.setProperty("wgmgr.peers-file", tempDir.resolve("peers.conf").toString());
        p.setProperty("wgmgr.sync-command", syncCommand);
        p.setProperty("wgmgr.sync-timeout-seconds", "1");
        return new WireguardService(WgKeymanConfig.fromProperties(p), false);
    }

    private Path script(String body) throws Exception {
        Path script = tempDir.resolve("sync.sh");
        Files.writeString(script, "#!/bin/sh\n" + body + "\n");
        Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("rwx------"));
        return script;
    }

    private void assertSaysNothingInternal(String shown) {
        assertNotNull(shown, "the user is not told that anything went wrong");
        assertFalse(shown.contains(tempDir.toString()), "file path shown: " + shown);
        assertFalse(shown.matches("(?s).*(exit code|error=|sudo|/etc/|\\.sh|\\.conf|Exception).*"), "internal detail shown: " + shown);
    }

    @Test
    void outputOfAFailingSyncCommandIsLoggedNotReturned() throws Exception {
        Path script = script("echo 'sudo: unable to open /etc/sudoers.d/90-wg-keyman: SECRET-DETAIL-7391'; exit 3");

        WireguardService.WireguardResult result = service(script.toString()).processPublicKey("test@example.com", key(1));

        assertTrue(result.valid(), "the key is registered even though the reload failed");
        assertSaysNothingInternal(result.warningMessage());
        assertFalse(result.warningMessage().contains("SECRET-DETAIL-7391"), result.warningMessage());
        // ... but the administrator can still find out what happened
        assertTrue(log().contains("SECRET-DETAIL-7391"), log());
        assertTrue(log().contains("exit code 3"), log());
    }

    @Test
    void failureToStartTheSyncCommandIsLoggedNotReturned() {
        WireguardService.WireguardResult result =
                service("/nonexistent/dir/wg-sync-cmd").processPublicKey("test@example.com", key(1));

        assertTrue(result.valid());
        assertSaysNothingInternal(result.warningMessage());
        assertFalse(result.warningMessage().contains("nonexistent"), result.warningMessage());
        assertTrue(log().contains("/nonexistent/dir/wg-sync-cmd"), log());
    }

    @Test
    void timeoutIsLoggedNotDescribed() throws Exception {
        Path script = script("sleep 30");

        WireguardService.WireguardResult result = service(script.toString()).processPublicKey("test@example.com", key(1));

        assertTrue(result.valid());
        assertSaysNothingInternal(result.warningMessage());
        assertFalse(result.warningMessage().matches("(?s).*\\d.*"), "timing detail shown: " + result.warningMessage());
        assertTrue(log().contains("timed out after 1 seconds"), log());
    }

    @Test
    void failureToWriteThePeersFileIsLoggedNotReturnedByAdminOperations() throws Exception {
        // Something that cannot be replaced by a file: a non-empty directory where the peers file goes.
        Path peers = Files.createDirectory(tempDir.resolve("peers.conf"));
        Files.writeString(peers.resolve("in-the-way"), "");

        String warning = service("none").addManualPeer(key(2), "10.0.0.100/32");

        assertSaysNothingInternal(warning);
        assertTrue(log().contains("Could not save peers config"), log());
        assertTrue(log().contains(peers.toString()), log());
    }
}
