package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.Base64;
import java.util.Map;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The web server and the admin CLI are separate processes working on the same peers file and users
 * file. Each is modelled here by its own {@link WireguardService} over the same files: {@code server}
 * is long-lived, {@code cli()} is a fresh instance per command, exactly as the CLI builds one.
 */
class SplitBrainTest {

    @TempDir
    Path dir;

    private Path peers;
    private WireguardServiceTest.TestWgKeymanConfig config;
    private WireguardService server;

    @BeforeEach
    void setUp() {
        peers = dir.resolve("peers.conf");
        config = new WireguardServiceTest.TestWgKeymanConfig(Map.of("test@example.com", 5, "admin@example.com", 10))
                .withPeersFile(peers)
                .withSyncCommand("echo synced");
        server = new WireguardService(config, false);
    }

    private WireguardService cli() {
        return new WireguardService(config, false);
    }

    private static String key(int seed) {
        byte[] b = new byte[32];
        b[0] = (byte) seed;
        b[31] = 1;
        return Base64.getEncoder().encodeToString(b);
    }

    @Test
    void peerRevokedByTheCliIsNotResurrectedByTheNextSubmission() throws Exception {
        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());

        assertEquals(new WireguardService.Change(true, null), cli().removePeer("test@example.com"));
        assertFalse(Files.readString(peers).contains(key(1)));

        // Someone else submits a key; the server must not write its stale copy of the revoked peer back.
        assertTrue(server.processPublicKey("admin@example.com", key(2)).valid());

        String content = Files.readString(peers);
        assertFalse(content.contains(key(1)), "revoked peer came back:\n" + content);
        assertTrue(content.contains(key(2)));
    }

    @Test
    void serverStopsServingARevokedKeyWithoutARestart() {
        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());

        assertEquals(new WireguardService.Change(true, null), cli().removePeer("test@example.com"));

        assertNull(server.getPeerPublicKey("test@example.com"), "the download endpoint would still hand out a config");
        assertFalse(server.listPeers().containsKey("test@example.com"));
    }

    @Test
    void permanentPeerAddedByTheCliSurvivesTheNextSubmission() throws Exception {
        assertNull(cli().addManualPeer(key(7), "10.0.0.70/32"));

        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());

        String content = Files.readString(peers);
        assertTrue(content.contains(key(7)), "permanent peer was wiped:\n" + content);
        assertTrue(content.contains(key(1)));
    }

    @Test
    void permanentPeerRemovedByTheCliStaysRemoved() throws Exception {
        assertNull(cli().addManualPeer(key(7), "10.0.0.70/32"));
        server = new WireguardService(config, false); // the server starts up with the permanent peer present

        assertEquals(new WireguardService.Change(true, null), cli().removeManualPeer(key(7)));

        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());
        assertFalse(Files.readString(peers).contains(key(7)), "removed permanent peer came back");
    }

    @Test
    void keyRegisteredThroughTheServerCannotBeReusedByTheCli() {
        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());
        // And the other direction: a key the CLI just added is in use as far as the server is concerned.
        assertNull(cli().addManualPeer(key(7), "10.0.0.70/32"));

        WireguardService.WireguardResult result = server.processPublicKey("admin@example.com", key(7));
        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("already in use"), result.errorMessage());
    }

    @Test
    void peerOfAUserRemovedFromTheUsersFileIsDroppedAndArchivedOnTheNextSave() throws Exception {
        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());
        assertTrue(server.processPublicKey("admin@example.com", key(2)).valid());

        config.getUserHostNumbers().remove("test@example.com");
        assertNull(server.save());

        assertFalse(Files.readString(peers).contains(key(1)));
        assertNull(server.getPeerPublicKey("test@example.com"), "purged from memory as well as from the file");
        assertTrue(Files.readString(dir.resolve("peers.conf.old")).contains(key(1)));
        assertEquals(key(2), server.getPeerPublicKey("admin@example.com"));
    }

    @Test
    void anEditMadeByHandIsPickedUpToo() throws Exception {
        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());

        // An administrator appends a permanent peer with an editor (a plain in-place write).
        Files.writeString(peers, Files.readString(peers) + "[Peer]\nPublicKey = " + key(9) + "\nAllowedIPs = 10.0.0.90/32\n");

        assertTrue(server.isPublicKeyInUse(key(9), null));
        assertTrue(server.processPublicKey("admin@example.com", key(2)).valid());
        assertTrue(Files.readString(peers).contains(key(9)), "hand-added peer was wiped");
    }

    @Test
    void peersFileIsReplacedAtomicallyNotRewrittenInPlace() throws Exception {
        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());
        // A second name for the file as it is now. A rewrite in place would change what this name
        // shows (and expose a half-written file to readers); replacing the file leaves it untouched.
        Path snapshot = dir.resolve("snapshot");
        Files.createLink(snapshot, peers);
        String before = Files.readString(snapshot);

        assertTrue(server.processPublicKey("admin@example.com", key(2)).valid());

        assertEquals(before, Files.readString(snapshot));
        assertTrue(Files.readString(peers).contains(key(2)));
        try (var files = Files.list(dir)) {
            assertTrue(files.noneMatch(f -> f.getFileName().toString().endsWith(".tmp")), "no temp files left behind");
        }
    }

    @Test
    void replacingThePeersFileKeepsItsPermissions() throws Exception {
        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());
        var mode = java.nio.file.attribute.PosixFilePermissions.fromString("rw-r-----");
        Files.setPosixFilePermissions(peers, mode);

        assertTrue(server.processPublicKey("admin@example.com", key(2)).valid());

        assertEquals(mode, Files.getPosixFilePermissions(peers));
    }

    @Test
    void peersFileBehindASymlinkIsReplacedWithoutBreakingTheLink() throws Exception {
        Path realDir = Files.createDirectory(dir.resolve("real"));
        Path real = realDir.resolve("peers.conf");
        Files.writeString(real, "");
        Files.createSymbolicLink(peers, real);
        server = new WireguardService(config, false);

        assertTrue(server.processPublicKey("test@example.com", key(1)).valid());

        assertTrue(Files.isSymbolicLink(peers), "the link itself must survive");
        assertTrue(Files.readString(real).contains(key(1)));
    }

    @Test
    void layoutWhereOnlyTheFileIsWritableStillWorks() throws Exception {
        // e.g. a peers file the service may write, in a directory it may not: no lock file and no
        // temp file can be created there. The change must still be made (in place), not refused.
        Path locked = Files.createDirectory(dir.resolve("locked"));
        Path file = locked.resolve("peers.conf");
        Files.writeString(file, "");
        config.withPeersFile(file);
        server = new WireguardService(config, false);
        var readOnly = java.nio.file.attribute.PosixFilePermissions.fromString("r-xr-xr-x");
        var original = Files.getPosixFilePermissions(locked);
        Files.setPosixFilePermissions(locked, readOnly);
        try {
            assertTrue(server.processPublicKey("test@example.com", key(1)).valid());
            assertTrue(Files.readString(file).contains(key(1)));
            assertEquals(key(1), cli().getPeerPublicKey("test@example.com"));
        } finally {
            Files.setPosixFilePermissions(locked, original);
        }
    }

    @Test
    void removingTheLastUserRevokesTheirAuthorization() throws Exception {
        Path users = dir.resolve("users.lst");
        Files.writeString(users, "5 test@example.com\n");
        Properties p = new Properties();
        p.setProperty("wgmgr.server", "10.0.0.1");
        p.setProperty("wgmgr.network", "10.0.0.0/24");
        p.setProperty("wgmgr.server-endpoint", "vpn.example.com:51820");
        p.setProperty("wgmgr.server-public-key", "TestServerPublicKey123456789012345678901234=");
        p.setProperty("wgmgr.users-file", users.toString());
        WgKeymanConfig running = WgKeymanConfig.fromProperties(p);
        assertTrue(running.getUserHostNumbers().containsKey("test@example.com"));

        // 'user remove' of the only user leaves an empty users file behind.
        Files.writeString(users, "");
        Files.setLastModifiedTime(users, FileTime.fromMillis(System.currentTimeMillis() + 5000));

        assertFalse(running.getUserHostNumbers().containsKey("test@example.com"),
                "the removed user is still authorized in memory");
        assertTrue(running.getUserHostNumbers().isEmpty());
    }
}
