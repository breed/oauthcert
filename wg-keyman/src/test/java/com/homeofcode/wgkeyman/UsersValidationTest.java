package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/** What a hand-edited users.lst may and may not hand out. */
class UsersValidationTest {

    static final String SERVER_KEY = "TestServerPublicKey123456789012345678901234=";

    @TempDir
    Path tempDir;

    private Properties props(String network, String server, String usersFile) throws Exception {
        Path users = tempDir.resolve("users.lst");
        Files.writeString(users, usersFile);
        Properties p = new Properties();
        p.setProperty("wgmgr.server", server);
        p.setProperty("wgmgr.network", network);
        p.setProperty("wgmgr.server-endpoint", "vpn.example.com:51820");
        p.setProperty("wgmgr.server-public-key", SERVER_KEY);
        p.setProperty("wgmgr.users-file", users.toString());
        return p;
    }

    private Map<String, Integer> users(String network, String server, String usersFile) throws Exception {
        return WgKeymanConfig.fromProperties(props(network, server, usersFile)).getUserHostNumbers();
    }

    @Test
    void twoUsersCannotShareAHostNumber() throws Exception {
        // Both would get AllowedIPs 10.0.0.5/32: WireGuard routes that address to whichever peer
        // was configured last, so one user receives the other's traffic.
        assertEquals(Map.of("first@example.com", 5, "other@example.com", 6),
                users("10.0.0.0/24", "10.0.0.1", "5 first@example.com\n5 second@example.com\n6 other@example.com\n"));
    }

    @Test
    void aUserListedTwiceKeepsTheFirstHostNumber() throws Exception {
        assertEquals(Map.of("a@example.com", 5),
                users("10.0.0.0/24", "10.0.0.1", "5 a@example.com\n6 A@Example.com\n"));
    }

    @Test
    void theServersOwnAddressIsNotHandedToAUser() throws Exception {
        assertEquals(Map.of("b@example.com", 5),
                users("10.0.0.0/24", "10.0.0.1", "1 a@example.com\n5 b@example.com\n"));
        assertEquals(Map.of("b@example.com", 5),
                users("fd00::/64", "fd00::1", "1 a@example.com\n5 b@example.com\n"));
        // however the server address happens to be spelled
        assertEquals(Map.of("b@example.com", 5),
                users("fd00::/64", "fd00:0:0:0:0:0:0:a", "a a@example.com\n5 b@example.com\n"));
    }

    @Test
    void ipv4HostNumbersMustFitTheLastOctet() throws Exception {
        assertEquals(Map.of("ok@example.com", 254),
                users("10.0.0.0/24", "10.0.0.1",
                        "0 zero@example.com\n255 broadcast@example.com\n300 big@example.com\n-3 negative@example.com\n254 ok@example.com\n"));
    }

    @Test
    void ipv6HostNumbersMustFitOneGroup() throws Exception {
        // 0x10000 would be written as fd00::10000/128, which is not an address.
        assertEquals(Map.of("ok@example.com", 0xffff),
                users("fd00::/64", "fd00::1", "10000 big@example.com\n0 zero@example.com\nffff ok@example.com\n"));
    }

    @Test
    void hostNumbersMustFallInsideASmallNetwork() throws Exception {
        // 10.0.0.16/28 is .16 (network) to .31 (broadcast).
        assertEquals(Map.of("in@example.com", 18),
                users("10.0.0.16/28", "10.0.0.17",
                        "5 outside@example.com\n18 in@example.com\n31 broadcast@example.com\n16 network@example.com\n"));
    }

    @Test
    void namesWithWhitespaceOrControlCharactersAreNotLoaded() throws Exception {
        assertEquals(Map.of("ok@example.com", 6),
                users("10.0.0.0/24", "10.0.0.1", "5 two words@example.com\n6 ok@example.com\n7 bell\u0007@example.com\n"));
    }

    @Test
    void placeholderServerKeyIsRejected() throws Exception {
        Properties p = props("10.0.0.0/24", "10.0.0.1", "5 a@example.com\n");
        p.setProperty("wgmgr.server-public-key", "REPLACE_WITH_SERVER_PUBLIC_KEY");
        RuntimeException e = assertThrows(RuntimeException.class, () -> WgKeymanConfig.fromProperties(p));
        assertTrue(e.getMessage().contains("wgmgr.server-public-key"), e.getMessage());
    }

    @Test
    void nonCanonicalServerKeyIsRejected() throws Exception {
        // wg refuses a config holding this key, so every client config handed out would be unusable.
        Properties p = props("10.0.0.0/24", "10.0.0.1", "5 a@example.com\n");
        p.setProperty("wgmgr.server-public-key", "TestServerPublicKey123456789012345678901235=");
        assertThrows(RuntimeException.class, () -> WgKeymanConfig.fromProperties(p));
    }

    @Test
    void interfaceNameIsRestrictedToWhatWireguardAllows() throws Exception {
        for (String bad : new String[]{"wg0; touch /tmp/x", "wg0 --now", "../wg0", "averyveryverylongname", "wg/0"}) {
            Properties p = props("10.0.0.0/24", "10.0.0.1", "5 a@example.com\n");
            p.setProperty("wgmgr.interface", bad);
            RuntimeException e = assertThrows(RuntimeException.class, () -> WgKeymanConfig.fromProperties(p), bad);
            assertTrue(e.getMessage().contains("wgmgr.interface"), e.getMessage());
        }
        Properties ok = props("10.0.0.0/24", "10.0.0.1", "5 a@example.com\n");
        ok.setProperty("wgmgr.interface", "wg-research_0");
        assertEquals("wg-research_0", WgKeymanConfig.fromProperties(ok).getWgInterface());
    }

    @Test
    void serverAddressMustBeAnAddress() throws Exception {
        Properties p = props("10.0.0.0/24", "vpn.example.com", "5 a@example.com\n");
        RuntimeException e = assertThrows(RuntimeException.class, () -> WgKeymanConfig.fromProperties(p));
        assertTrue(e.getMessage().contains("wgmgr.server"), e.getMessage());
    }
}
