package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class WireguardServiceTest {

    @TempDir
    Path tempDir;

    private WireguardService service;

    @BeforeEach
    void setUp() {
        service = new WireguardService(config());
    }

    /** A config whose peers file (and its lock and archive) live in this test's own directory. */
    private TestWgKeymanConfig config() {
        return new TestWgKeymanConfig(Map.of("test@example.com", 5, "admin@example.com", 10))
                .withPeersFile(peersPath());
    }

    /** Build a distinct, valid 44-char WireGuard public key for the given seed. */
    private static String key(int seed) {
        byte[] b = new byte[32];
        b[0] = (byte) seed;
        b[31] = (byte) seed;
        return Base64.getEncoder().encodeToString(b);
    }

    @Test
    void testIsAuthorizedUser_AuthorizedUser() {
        assertTrue(service.isAuthorizedUser("test@example.com"));
        assertTrue(service.isAuthorizedUser("admin@example.com"));
    }

    @Test
    void testIsAuthorizedUser_UnauthorizedUser() {
        assertFalse(service.isAuthorizedUser("unknown@example.com"));
    }

    @Test
    void testGetHostNumber() {
        assertEquals(5, service.getHostNumber("test@example.com"));
        assertEquals(10, service.getHostNumber("admin@example.com"));
        assertNull(service.getHostNumber("unknown@example.com"));
    }

    @Test
    void testGenerateWireguardConfig() {
        String config = service.generateWireguardConfig("test@example.com", "testpubkey");
        assertTrue(config.contains("[Interface]"));
        assertTrue(config.contains("[Peer]"));
        assertTrue(config.contains("Address = 10.0.0.5/32"));
        assertTrue(config.contains("PersistentKeepalive = 25"));
    }

    // Tests for processPublicKey (OAuth flow)

    @Test
    void testProcessPublicKey_Success() {
        String validPublicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        WireguardService.WireguardResult result = service.processPublicKey("test@example.com", validPublicKey);

        assertTrue(result.valid());
        assertNull(result.errorMessage());
        assertEquals("test@example.com", result.commonName());
        assertEquals(validPublicKey, result.wireguardPublicKey());
        assertNotNull(result.wireguardConfig());
        assertTrue(result.wireguardConfig().contains("[Interface]"));
        assertTrue(result.wireguardConfig().contains("Address = 10.0.0.5/32"));
    }

    @Test
    void testProcessPublicKey_UnauthorizedUser() {
        String validPublicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        WireguardService.WireguardResult result = service.processPublicKey("unknown@example.com", validPublicKey);

        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("not authorized"));
    }

    @Test
    void testProcessPublicKey_UnauthorizedUser_IsNotAddedAsPeer() {
        String validPublicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        service.processPublicKey("unknown@example.com", validPublicKey);

        // A user that authenticates but is not in the user list must never be persisted as a peer.
        assertFalse(service.listPeers().containsKey("unknown@example.com"));
    }

    @Test
    void testProcessPublicKey_ControlCharInEmail_IsRejected() {
        String validPublicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        WireguardService.WireguardResult result = service.processPublicKey("test@example.com\nfoo", validPublicKey);
        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("Invalid user identifier"));
    }

    @Test
    void testGetPeerPublicKey() {
        String validPublicKey = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        service.processPublicKey("test@example.com", validPublicKey);
        assertEquals(validPublicKey, service.getPeerPublicKey("test@example.com"));
        assertNull(service.getPeerPublicKey("not-a-user@example.com"));
    }

    @Test
    void testListPeersReturnsDefensiveCopy() {
        service.listPeers().put("injected@example.com", "x");
        assertFalse(service.listPeers().containsKey("injected@example.com"));
    }

    // Permanent (manual) peers

    @Test
    void testManualPeerAddListRemove() {
        String key = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        service.addManualPeer(key, "10.9.9.9/32");
        assertTrue(service.listManualPeers().stream().anyMatch(p -> p.publicKey().equals(key)));

        assertTrue(service.removeManualPeer(key).changed());
        assertFalse(service.listManualPeers().stream().anyMatch(p -> p.publicKey().equals(key)));
        assertFalse(service.removeManualPeer(key).changed()); // already gone
    }

    @Test
    void testAddManualPeerRejectsInvalidKey() {
        assertThrows(IllegalArgumentException.class, () -> service.addManualPeer("tooshort", "10.0.0.9/32"));
    }

    @Test
    void testAddManualPeerRejectsAllowedIpsInjection() {
        String key = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
        assertThrows(IllegalArgumentException.class, () -> service.addManualPeer(key, "10.0.0.9/32\n[Peer]"));
    }

    @Test
    void testProcessPublicKey_EmptyPublicKey() {
        WireguardService.WireguardResult result = service.processPublicKey("test@example.com", "");

        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("required"));
    }

    @Test
    void testProcessPublicKey_NullPublicKey() {
        WireguardService.WireguardResult result = service.processPublicKey("test@example.com", null);

        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("required"));
    }

    @Test
    void testProcessPublicKey_InvalidPublicKeyFormat_TooShort() {
        WireguardService.WireguardResult result = service.processPublicKey("test@example.com", "shortkey");

        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("44 characters"));
    }

    @Test
    void testProcessPublicKey_InvalidPublicKeyFormat_TooLong() {
        // 45 characters - too long
        WireguardService.WireguardResult result =
                service.processPublicKey("test@example.com", "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14==");

        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("44 characters"));
    }

    @Test
    void testProcessPublicKey_InvalidPublicKeyFormat_InvalidChars() {
        // 44 characters, ends with =, but has invalid base64 characters (!)
        WireguardService.WireguardResult result =
                service.processPublicKey("test@example.com", "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8!!!!=");

        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("not valid base64"));
    }

    @Test
    void testProcessPublicKey_InvalidPublicKeyFormat_NotEndingWithEquals() {
        // 44 characters but doesn't end with =
        WireguardService.WireguardResult result =
                service.processPublicKey("test@example.com", "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14A");

        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("end with '='"));
    }

    @Test
    void testValidateWireguardPublicKey_Valid() {
        assertNull(service.validateWireguardPublicKey("xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14="));
    }

    @Test
    void testValidateWireguardPublicKey_Null() {
        String error = service.validateWireguardPublicKey(null);
        assertNotNull(error);
        assertTrue(error.contains("required"));
    }

    @Test
    void testValidateWireguardPublicKey_Empty() {
        String error = service.validateWireguardPublicKey("");
        assertNotNull(error);
        assertTrue(error.contains("required"));
    }

    @Test
    void testValidateWireguardPublicKey_WrongLength() {
        String error = service.validateWireguardPublicKey("tooshort=");
        assertNotNull(error);
        assertTrue(error.contains("44 characters"));
    }

    @Test
    void testValidateWireguardPublicKey_NotEndingWithEquals() {
        String error = service.validateWireguardPublicKey("xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14A");
        assertNotNull(error);
        assertTrue(error.contains("end with '='"));
    }

    @Test
    void testValidateWireguardPublicKey_InvalidBase64() {
        String error = service.validateWireguardPublicKey("xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8H!!!=");
        assertNotNull(error);
        assertTrue(error.contains("not valid base64"));
    }

    @Test
    void testProcessPublicKey_WhitespaceIsTrimmed() {
        String validPublicKey = "  xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=  ";
        WireguardService.WireguardResult result = service.processPublicKey("test@example.com", validPublicKey);

        assertTrue(result.valid());
        assertEquals("xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=", result.wireguardPublicKey());
    }

    @Test
    void testProcessPublicKey_MultipleUsersGetDifferentAddresses() {
        // Distinct users must use distinct keys (keys are globally unique).
        WireguardService.WireguardResult testResult = service.processPublicKey("test@example.com", key(11));
        assertTrue(testResult.valid());
        assertTrue(testResult.wireguardConfig().contains("Address = 10.0.0.5/32"));

        WireguardService.WireguardResult adminResult = service.processPublicKey("admin@example.com", key(12));
        assertTrue(adminResult.valid());
        assertTrue(adminResult.wireguardConfig().contains("Address = 10.0.0.10/32"));
    }

    @Test
    void testProcessPublicKey_RejectsKeyUsedByAnotherUser() {
        String k = key(201);
        assertTrue(service.processPublicKey("test@example.com", k).valid());

        WireguardService.WireguardResult result = service.processPublicKey("admin@example.com", k);
        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("already in use"));
    }

    @Test
    void testProcessPublicKey_AllowsResubmittingOwnKey() {
        String k = key(202);
        assertTrue(service.processPublicKey("test@example.com", k).valid());
        assertTrue(service.processPublicKey("test@example.com", k).valid());
    }

    @Test
    void testProcessPublicKey_RejectsKeyUsedByPermanentPeer() {
        String k = key(203);
        service.addManualPeer(k, "10.0.0.40/32");

        WireguardService.WireguardResult result = service.processPublicKey("test@example.com", k);
        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("already in use"));
    }

    @Test
    void testAddManualPeer_RejectsKeyUsedByManagedUser() {
        String k = key(204);
        assertTrue(service.processPublicKey("admin@example.com", k).valid());
        assertThrows(IllegalArgumentException.class, () -> service.addManualPeer(k, "10.0.0.41/32"));
    }

    // Identifiers are matched in lower case everywhere: users.lst, the peers file, and lookups.

    @Test
    void testUserIdentifiersAreCaseInsensitive() throws Exception {
        assertTrue(service.isAuthorizedUser("Test@Example.COM"));
        assertEquals(5, service.getHostNumber("TEST@example.com"));

        WireguardService.WireguardResult result = service.processPublicKey("Test@Example.com", key(31));
        assertTrue(result.valid(), result.errorMessage());
        assertEquals("test@example.com", result.commonName());
        assertEquals(key(31), service.getPeerPublicKey("TEST@EXAMPLE.COM"));
        assertTrue(Files.readString(peersPath()).contains("test@example.com"));
        assertFalse(Files.readString(peersPath()).contains("Test@Example.com"));

        // Re-submitting under another capitalisation is the same user, not a second peer.
        assertTrue(service.processPublicKey("TEST@example.com", key(32)).valid());
        assertEquals(1, service.listPeers().size());
        assertTrue(service.removePeer("tEsT@example.com").changed());
    }

    @Test
    void testPeersFileWrittenWithMixedCaseCnIsReadInLowerCase() throws Exception {
        Files.writeString(peersPath(), "[Peer]\n# Generated by wg-keyman on 2026-01-01T00:00:00\n# Test@Example.com\n"
                + "PublicKey = " + key(33) + "\nAllowedIPs = 10.0.0.5/32\n");
        WireguardService reloaded = new WireguardService(config());

        assertEquals(key(33), reloaded.getPeerPublicKey("test@example.com"));
        assertEquals(java.util.Set.of("test@example.com"), reloaded.listPeers().keySet());
    }

    // Key canonicalisation: wireguard-tools rejects keys that java.util.Base64 happily decodes, and a
    // single such key in peers.conf makes every later reload fail for every user.

    /** Canonical key ending "...Q14=" and the same 32 bytes with the two unused trailing bits set. */
    private static final String CANONICAL_KEY = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ14=";
    private static final String NON_CANONICAL_KEY = "xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ15=";
    private static final String ALL_ZERO_KEY = Base64.getEncoder().encodeToString(new byte[32]);

    private Path peersPath() {
        return tempDir.resolve("peers.conf");
    }

    @Test
    void testNonCanonicalKeyDecodesToTheSameBytesAsTheCanonicalOne() {
        // Guards the fixture: the two strings differ only in bits the decoder throws away.
        assertArrayEquals(Base64.getDecoder().decode(CANONICAL_KEY), Base64.getDecoder().decode(NON_CANONICAL_KEY));
    }

    @Test
    void testValidateWireguardPublicKey_RejectsNonCanonicalBase64() {
        String error = service.validateWireguardPublicKey(NON_CANONICAL_KEY);
        assertNotNull(error, "a key wireguard-tools would refuse to load must be rejected");
        assertTrue(error.contains("canonical"), error);
    }

    @Test
    void testProcessPublicKey_NonCanonicalKeyIsNeverWrittenToPeersFile() throws Exception {
        WireguardService.WireguardResult result = service.processPublicKey("test@example.com", NON_CANONICAL_KEY);

        assertFalse(result.valid());
        assertNull(service.getPeerPublicKey("test@example.com"));
        assertFalse(Files.exists(peersPath()) && Files.readString(peersPath()).contains(NON_CANONICAL_KEY));
    }

    @Test
    void testValidateWireguardPublicKey_RejectsAllZeroKey() {
        String error = service.validateWireguardPublicKey(ALL_ZERO_KEY);
        assertNotNull(error);
        assertTrue(error.contains("all-zero"), error);
    }

    @Test
    void testValidateWireguardPublicKey_RejectsServerPublicKey() {
        String error = service.validateWireguardPublicKey("TestServerPublicKey123456789012345678901234=");
        assertNotNull(error);
        assertTrue(error.contains("server"), error);
    }

    @Test
    void testProcessPublicKey_RejectsServerPublicKey() {
        assertFalse(service.processPublicKey("test@example.com", "TestServerPublicKey123456789012345678901234=").valid());
    }

    @Test
    void testAddManualPeer_RejectsServerPublicKey() {
        assertThrows(IllegalArgumentException.class,
                () -> service.addManualPeer("TestServerPublicKey123456789012345678901234=", "10.0.0.42/32"));
    }

    @Test
    void testIsPublicKeyInUse_ComparesKeysNotTheirSpelling() throws Exception {
        // A hand-maintained permanent peer spelled non-canonically is still the same key.
        Files.writeString(peersPath(), "[Peer]\nPublicKey = " + NON_CANONICAL_KEY + "\nAllowedIPs = 10.0.0.77/32\n");
        WireguardService reloaded = new WireguardService(config());

        assertTrue(reloaded.isPublicKeyInUse(CANONICAL_KEY, null));
        WireguardService.WireguardResult result = reloaded.processPublicKey("test@example.com", CANONICAL_KEY);
        assertFalse(result.valid());
        assertTrue(result.errorMessage().contains("already in use"), result.errorMessage());
    }

    @Test
    void testRemoveManualPeer_MatchesKeysNotTheirSpelling() throws Exception {
        Files.writeString(peersPath(), "[Peer]\nPublicKey = " + NON_CANONICAL_KEY + "\nAllowedIPs = 10.0.0.77/32\n");
        WireguardService reloaded = new WireguardService(config());

        assertTrue(reloaded.removeManualPeer(CANONICAL_KEY).changed());
        assertTrue(reloaded.listManualPeers().isEmpty());
    }

    /**
     * Test config that supplies values directly instead of loading from files, so the service can
     * be exercised without a CA cert or users file on disk.
     */
    static class TestWgKeymanConfig extends WgKeymanConfig {
        private final Map<String, Integer> users;
        private String peersFile = System.getProperty("java.io.tmpdir") + "/wg-keyman-test-peers.conf";
        // Use echo for testing to avoid actually running wg commands
        private String syncCommand = "echo test-sync";
        private int syncTimeoutSeconds = 10;

        TestWgKeymanConfig(Map<String, Integer> users) {
            this.users = new java.util.HashMap<>(users);
        }

        TestWgKeymanConfig withPeersFile(Path peersFile) {
            this.peersFile = peersFile.toString();
            return this;
        }

        TestWgKeymanConfig withSyncCommand(String syncCommand) {
            this.syncCommand = syncCommand;
            return this;
        }

        TestWgKeymanConfig withSyncTimeoutSeconds(int syncTimeoutSeconds) {
            this.syncTimeoutSeconds = syncTimeoutSeconds;
            return this;
        }

        @Override
        public Map<String, Integer> getUserHostNumbers() {
            return users;
        }

        @Override
        public String getServerAddress() {
            return "10.0.0.1";
        }

        @Override
        public String getNetwork() {
            return "10.0.0.0/24";
        }

        @Override
        public String getServerEndpoint() {
            return "vpn.example.com:51820";
        }

        @Override
        public String getServerPublicKey() {
            return "TestServerPublicKey123456789012345678901234=";
        }

        @Override
        public String getClientAddress(int hostNumber) {
            return "10.0.0." + hostNumber + "/32";
        }

        @Override
        public String getAllowedIps() {
            return "10.0.0.0/24";
        }

        @Override
        public String getPeersFile() {
            return peersFile;
        }

        @Override
        public String getWgInterface() {
            return "wg-test";
        }

        @Override
        public String getSyncCommand() {
            return syncCommand;
        }

        @Override
        public int getSyncTimeoutSeconds() {
            return syncTimeoutSeconds;
        }
    }
}
