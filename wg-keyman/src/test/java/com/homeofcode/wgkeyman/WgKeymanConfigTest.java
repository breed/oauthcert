package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

class WgKeymanConfigTest {

    @TempDir
    Path tempDir;

    private WgKeymanConfig configForNetwork(String network) throws Exception {
        Path users = tempDir.resolve("users.lst");
        Files.writeString(users, "5 test@example.com\n");
        Properties p = new Properties();
        p.setProperty("wgmgr.server", "10.0.0.1");
        p.setProperty("wgmgr.network", network);
        p.setProperty("wgmgr.server-endpoint", "vpn.example.com:51820");
        p.setProperty("wgmgr.server-public-key", "TestServerPublicKey123456789012345678901234=");
        p.setProperty("wgmgr.users-file", users.toString());
        return WgKeymanConfig.fromProperties(p);
    }

    @Test
    void usersAreKeyedInLowerCase() throws Exception {
        Path users = tempDir.resolve("users.lst");
        Files.writeString(users, "5 Test@Example.com\n6  MixedCase@EXAMPLE.org  \n");
        Properties p = new Properties();
        p.setProperty("wgmgr.server", "10.0.0.1");
        p.setProperty("wgmgr.network", "10.0.0.0/24");
        p.setProperty("wgmgr.server-endpoint", "vpn.example.com:51820");
        p.setProperty("wgmgr.server-public-key", "TestServerPublicKey123456789012345678901234=");
        p.setProperty("wgmgr.users-file", users.toString());

        assertEquals(java.util.Map.of("test@example.com", 5, "mixedcase@example.org", 6),
                WgKeymanConfig.fromProperties(p).getUserHostNumbers());
    }

    @Test
    void shippedConfigurationRequestsTheOpenidScope() throws Exception {
        // Without 'openid' Spring Security does a plain OAuth2 UserInfo lookup instead of validating
        // an ID token (signature, issuer, audience, nonce).
        Properties shipped = new Properties();
        try (var in = Files.newInputStream(Path.of("src/main/resources/application.properties"))) {
            shipped.load(in);
        }
        String scope = shipped.getProperty("spring.security.oauth2.client.registration.google.scope");
        assertTrue(java.util.List.of(scope.split("\\s*,\\s*")).contains("openid"), "scope is: " + scope);
    }

    @Test
    void ipv4ClientAddressValid() throws Exception {
        assertEquals("10.0.0.5/32", configForNetwork("10.0.0.0/24").getClientAddress(5));
    }

    @Test
    void ipv4ClientAddressOutOfRangeThrows() throws Exception {
        WgKeymanConfig c = configForNetwork("10.0.0.0/24");
        assertThrows(IllegalArgumentException.class, () -> c.getClientAddress(255));
        assertThrows(IllegalArgumentException.class, () -> c.getClientAddress(0));
        assertThrows(IllegalArgumentException.class, () -> c.getClientAddress(-1));
    }

    @Test
    void ipv6ClientAddressValid() throws Exception {
        assertEquals("fd00::a/128", configForNetwork("fd00::/64").getClientAddress(10));
    }

    @Test
    void ipv6ClientAddressNonPositiveThrows() throws Exception {
        WgKeymanConfig c = configForNetwork("fd00::/64");
        assertThrows(IllegalArgumentException.class, () -> c.getClientAddress(0));
    }
}
