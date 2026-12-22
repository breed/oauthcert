package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Base64;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The peers file and its archive name every VPN user and their address, and in a deployment that
 * still points {@code wgmgr.peers-file} at a wg-quick config they hold the server's private key.
 * They must be readable by their owner only, whatever the process umask happens to be.
 */
class FilePermissionsTest {

    private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> WORLD_READABLE = PosixFilePermissions.fromString("rw-r--r--");

    @TempDir
    Path dir;

    private Path peers;
    private Path archive;
    private WireguardServiceTest.TestWgKeymanConfig config;
    private WireguardService service;

    @BeforeEach
    void setUp() {
        peers = dir.resolve("peers.conf");
        archive = dir.resolve("peers.conf.old");
        config = new WireguardServiceTest.TestWgKeymanConfig(Map.of("test@example.com", 5, "admin@example.com", 10))
                .withPeersFile(peers)
                .withSyncCommand("echo synced");
        service = new WireguardService(config, false);
    }

    private static String key(int seed) {
        byte[] b = new byte[32];
        b[0] = (byte) seed;
        b[31] = 1;
        return Base64.getEncoder().encodeToString(b);
    }

    @Test
    void newPeersFileAndArchiveAreOwnerOnly() throws Exception {
        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        assertTrue(service.processPublicKey("test@example.com", key(2)).valid());

        assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(peers));
        assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(archive));
    }

    @Test
    void existingWorldReadableFilesAreTightened() throws Exception {
        Files.writeString(peers, "[Peer]\nPublicKey = " + key(9) + "\nAllowedIPs = 10.0.0.90/32\n");
        Files.setPosixFilePermissions(peers, WORLD_READABLE);
        Files.writeString(archive, "# older history\n");
        Files.setPosixFilePermissions(archive, WORLD_READABLE);
        service = new WireguardService(config, false);

        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        assertTrue(service.processPublicKey("test@example.com", key(2)).valid());

        assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(peers));
        assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(archive));
        assertTrue(Files.readString(archive).startsWith("# older history\n"), "existing history is kept");
    }

    @Test
    void rotatedArchiveStaysOwnerOnly() throws Exception {
        service.setArchiveMaxBytes(500);
        for (int i = 0; i < 12; i++) {
            assertTrue(service.processPublicKey("test@example.com", key(i + 1)).valid());
        }
        Path rotated = dir.resolve("peers.conf.old.1");
        assertTrue(Files.exists(rotated));
        assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(rotated));
    }

    @Test
    void syncCommandNoneRunsNothing() {
        // For deployments where a root-owned systemd path unit applies the peers file.
        config.withSyncCommand("none");
        WireguardService.WireguardResult result = service.processPublicKey("test@example.com", key(1));
        assertTrue(result.valid());
        assertNull(result.warningMessage(), "'none' is not a command to run");
    }
}
