package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * How the service treats the peers file, its {@code .old} archive and the sync command when keys
 * are submitted: an unchanged key is a no-op, only superseded entries are archived, the archive is
 * bounded, and a hung sync command cannot hold the service hostage.
 */
class WireguardServiceArchiveTest {

    @TempDir
    Path dir;

    private Path peers;
    private Path archive;
    private Path syncLog;
    private WireguardServiceTest.TestWgKeymanConfig config;
    private WireguardService service;

    @BeforeEach
    void setUp() throws Exception {
        peers = dir.resolve("peers.conf");
        archive = dir.resolve("peers.conf.old");
        syncLog = dir.resolve("sync.log");

        // A sync command that leaves one line behind per invocation, so reloads can be counted.
        Path script = dir.resolve("sync.sh");
        Files.writeString(script, "#!/bin/sh\necho reload >> " + syncLog + "\n");
        assertTrue(script.toFile().setExecutable(true));

        config = new WireguardServiceTest.TestWgKeymanConfig(Map.of("test@example.com", 5, "admin@example.com", 10))
                .withPeersFile(peers)
                .withSyncCommand(script.toString());
        service = new WireguardService(config, false);
    }

    private static String key(int seed) {
        byte[] b = new byte[32];
        b[0] = (byte) seed;
        b[1] = (byte) (seed >> 8);
        b[31] = 1;
        return Base64.getEncoder().encodeToString(b);
    }

    private int reloads() throws IOException {
        return Files.exists(syncLog) ? Files.readAllLines(syncLog).size() : 0;
    }

    private String archived() throws IOException {
        return Files.exists(archive) ? Files.readString(archive) : "";
    }

    @Test
    void resubmittingTheRegisteredKeyTouchesNothing() throws Exception {
        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        assertEquals(1, reloads());
        byte[] before = Files.readAllBytes(peers);

        for (int i = 0; i < 20; i++) {
            WireguardService.WireguardResult again = service.processPublicKey("test@example.com", key(1));
            assertTrue(again.valid());
            assertNull(again.warningMessage());
            assertTrue(again.wireguardConfig().contains("Address = 10.0.0.5/32"), "the config is still returned");
        }

        assertEquals(1, reloads(), "an unchanged key must not reload WireGuard");
        assertArrayEquals(before, Files.readAllBytes(peers), "an unchanged key must not rewrite the peers file");
        assertFalse(Files.exists(archive), "an unchanged key supersedes nothing, so nothing is archived");
    }

    @Test
    void keyThatCouldNotBeSavedIsNotTreatedAsRegistered() throws Exception {
        Path missingDir = dir.resolve("not-there-yet");
        config.withPeersFile(missingDir.resolve("peers.conf"));
        service = new WireguardService(config, false);

        WireguardService.WireguardResult failed = service.processPublicKey("test@example.com", key(1));
        assertFalse(failed.valid(), "a key that never reached the peers file is not registered");
        assertFalse(failed.errorMessage().contains(missingDir.toString()), "no filesystem detail for the user");
        assertNull(service.getPeerPublicKey("test@example.com"));
        assertEquals(0, reloads(), "nothing changed, so nothing is reloaded");

        // Once the problem is fixed, the very same submission must go through rather than being
        // mistaken for a re-submission of an already registered key.
        Files.createDirectory(missingDir);
        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        assertTrue(Files.readString(missingDir.resolve("peers.conf")).contains(key(1)));
        assertEquals(1, reloads());
    }

    @Test
    void firstRegistrationArchivesNothing() throws Exception {
        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        assertTrue(service.processPublicKey("admin@example.com", key(2)).valid());
        assertEquals("", archived(), "adding peers supersedes nothing");
    }

    @Test
    void replacingAKeyArchivesOnlyTheSupersededEntry() throws Exception {
        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        assertTrue(service.processPublicKey("admin@example.com", key(2)).valid());
        assertTrue(service.processPublicKey("test@example.com", key(3)).valid());

        String old = archived();
        assertTrue(old.contains(key(1)), "the replaced key is archived");
        assertFalse(old.contains(key(2)), "another user's live entry is not archived");
        assertFalse(old.contains(key(3)), "the new key is not archived");
        assertTrue(old.contains("# Archived on "), old);
        assertTrue(old.lines().allMatch(l -> l.isEmpty() || l.startsWith("#")), "archived entries are commented out");
    }

    @Test
    void archiveGrowsByOneEntryPerReplacementNotByTheWholeHistory() throws Exception {
        // Twenty bystanders that no replacement below touches.
        StringBuilder bystanders = new StringBuilder();
        for (int i = 0; i < 20; i++) {
            bystanders.append("[Peer]\nPublicKey = ").append(key(1000 + i))
                    .append("\nAllowedIPs = 10.0.0.").append(100 + i).append("/32\n\n");
        }
        Files.writeString(peers, bystanders.toString());
        service = new WireguardService(config, false);
        assertTrue(service.processPublicKey("test@example.com", key(0)).valid());

        for (int i = 1; i <= 40; i++) {
            assertTrue(service.processPublicKey("test@example.com", key(i)).valid());
        }

        // 40 replacements of one ~220 byte entry. Archiving the whole peers file each time would be
        // more than five times this bound.
        assertTrue(Files.size(archive) <= 40 * 300, "archive is " + Files.size(archive) + " bytes");
        assertFalse(archived().contains(key(1000)), "bystanders are never archived");
        assertEquals(20, service.listManualPeers().size());
    }

    @Test
    void archiveIsCappedAndKeepsOnePreviousGeneration() throws Exception {
        long cap = 2000;
        service.setArchiveMaxBytes(cap);
        assertTrue(service.processPublicKey("test@example.com", key(0)).valid());

        for (int i = 1; i <= 200; i++) {
            assertTrue(service.processPublicKey("test@example.com", key(i)).valid());
        }

        Path previous = dir.resolve("peers.conf.old.1");
        assertTrue(Files.size(archive) <= cap, "archive is " + Files.size(archive) + " bytes");
        assertTrue(Files.exists(previous), "the outgrown archive is kept as one previous generation");
        assertTrue(Files.size(previous) <= cap);
        try (var files = Files.list(dir)) {
            assertEquals(2, files.filter(f -> f.getFileName().toString().startsWith("peers.conf.old")).count(),
                    "no further generations accumulate");
        }
        assertTrue(archived().contains(key(199)), "the most recent history is in the current archive");
    }

    @Test
    void removedPeersAreArchived() throws Exception {
        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        assertNull(service.addManualPeer(key(2), "10.0.0.60/32"));
        assertEquals("", archived());

        assertEquals(new WireguardService.Change(true, null), service.removePeer("test@example.com"));
        assertEquals(new WireguardService.Change(true, null), service.removeManualPeer(key(2)));

        assertTrue(archived().contains(key(1)), "a removed managed peer is archived");
        assertTrue(archived().contains(key(2)), "a removed permanent peer is archived");
    }

    @Test
    void rebuildingAnUnchangedFileArchivesNothing() throws Exception {
        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        for (int i = 0; i < 10; i++) {
            assertNull(service.save());
        }
        assertEquals("", archived(), "'peer sync' on an unchanged file must not grow the archive");
    }

    @Test
    void interfaceSectionIsNeverCopiedIntoTheArchive() throws Exception {
        Files.writeString(peers, "[Interface]\nPrivateKey = c2VjcmV0LXNlcnZlci1wcml2YXRlLWtleS1ieXRlcyE=\nListenPort = 51820\n\n");
        service = new WireguardService(config, false);

        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        assertTrue(service.processPublicKey("test@example.com", key(2)).valid());

        assertTrue(Files.readString(peers).contains("PrivateKey = c2VjcmV0"), "the live file keeps its preamble");
        assertFalse(archived().contains("PrivateKey"), "the server private key must not be copied into the archive");
    }

    @Test
    void hungSyncCommandIsKilledAndTheServiceStaysUsable() {
        config.withSyncCommand("sleep 30").withSyncTimeoutSeconds(1);

        WireguardService.WireguardResult result = assertTimeoutPreemptively(Duration.ofSeconds(8),
                () -> service.processPublicKey("test@example.com", key(1)));
        assertTrue(result.valid(), "the key is registered even though the reload did not finish");
        assertNotNull(result.warningMessage());
        assertTrue(result.warningMessage().contains("timed out"), result.warningMessage());

        // The lock was released: other callers are not stuck behind the hung command.
        assertEquals(key(1), assertTimeoutPreemptively(Duration.ofSeconds(2),
                () -> service.getPeerPublicKey("test@example.com")));
    }
}
