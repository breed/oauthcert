package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/** A bad configuration is reported as an exception the caller can handle, not by killing the JVM. */
class ConfigErrorsTest {

    @TempDir
    Path tempDir;

    private Properties valid() throws Exception {
        Path users = tempDir.resolve("users.lst");
        Files.writeString(users, "5 a@example.com\n");
        Properties p = new Properties();
        p.setProperty("wgmgr.server", "10.0.0.1");
        p.setProperty("wgmgr.network", "10.0.0.0/24");
        p.setProperty("wgmgr.server-endpoint", "vpn.example.com:51820");
        p.setProperty("wgmgr.server-public-key", UsersValidationTest.SERVER_KEY);
        p.setProperty("wgmgr.users-file", users.toString());
        return p;
    }

    @Test
    void missingSettingIsAnException() throws Exception {
        Properties p = valid();
        p.remove("wgmgr.server");
        ConfigurationException e = assertThrows(ConfigurationException.class, () -> WgKeymanConfig.fromProperties(p));
        assertTrue(e.getMessage().contains("wgmgr.server"), e.getMessage());
    }

    @Test
    void missingUsersFileIsAnException() throws Exception {
        Properties p = valid();
        p.setProperty("wgmgr.users-file", tempDir.resolve("nope.lst").toString());
        assertThrows(ConfigurationException.class, () -> WgKeymanConfig.fromProperties(p));
    }

    @Test
    void badNetworkAndTimeoutAreExceptions() throws Exception {
        Properties network = valid();
        network.setProperty("wgmgr.network", "10.0.0.0");
        assertThrows(ConfigurationException.class, () -> WgKeymanConfig.fromProperties(network));

        Properties timeout = valid();
        timeout.setProperty("wgmgr.sync-timeout-seconds", "soon");
        assertThrows(ConfigurationException.class, () -> WgKeymanConfig.fromProperties(timeout));
    }
}
