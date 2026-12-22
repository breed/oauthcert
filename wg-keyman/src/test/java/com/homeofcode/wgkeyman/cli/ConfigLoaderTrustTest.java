package com.homeofcode.wgkeyman.cli;

import com.homeofcode.wgkeyman.ConfigurationException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The CLI runs whatever {@code wgmgr.sync-command} its configuration names, usually as root, so it
 * must not take its configuration from a file somebody else could have written.
 */
class ConfigLoaderTrustTest {

    @TempDir
    Path tempDir;

    private String previousConfigLocation;

    @BeforeEach
    void rememberConfigLocation() {
        previousConfigLocation = System.getProperty("spring.config.location");
    }

    @AfterEach
    void restoreConfigLocation() {
        if (previousConfigLocation == null) {
            System.clearProperty("spring.config.location");
        } else {
            System.setProperty("spring.config.location", previousConfigLocation);
        }
    }

    private Path writeConfig(Path dir, Path marker) throws Exception {
        Files.writeString(dir.resolve("users.lst"), "5 test@example.com\n");
        Path props = dir.resolve("application.properties");
        Files.writeString(props, String.join("\n",
                "wgmgr.server=10.0.0.1",
                "wgmgr.network=10.0.0.0/24",
                "wgmgr.server-endpoint=vpn.example.com:51820",
                "wgmgr.server-public-key=TestServerPublicKey123456789012345678901234=",
                "wgmgr.users-file=" + dir.resolve("users.lst"),
                "wgmgr.peers-file=" + dir.resolve("peers.conf"),
                "wgmgr.sync-command=touch " + marker,
                ""));
        return props;
    }

    @Test
    void configurationWithOrdinaryPermissionsIsLoaded() throws Exception {
        Path props = writeConfig(tempDir, tempDir.resolve("marker"));
        Files.setPosixFilePermissions(props, PosixFilePermissions.fromString("rw-r-----"));
        System.setProperty("spring.config.location", props.toString());

        assertEquals("10.0.0.1", ConfigLoader.load().getProperty("wgmgr.server"));
    }

    @Test
    void worldWritableConfigurationIsRefused() throws Exception {
        Path props = writeConfig(tempDir, tempDir.resolve("marker"));
        Files.setPosixFilePermissions(props, PosixFilePermissions.fromString("rw-rw-rw-"));
        System.setProperty("spring.config.location", props.toString());

        ConfigurationException e = assertThrows(ConfigurationException.class, ConfigLoader::load);
        assertTrue(e.getMessage().contains(props.toString()), e.getMessage());
    }

    /**
     * The scenario itself: an administrator runs the CLI from a directory other people can write
     * to, with no configuration location set. The {@code application.properties} waiting there
     * names a command of somebody else's choosing.
     */
    @Test
    void plantedConfigurationInTheWorkingDirectoryIsNotRun() throws Exception {
        Path shared = Files.createDirectory(tempDir.resolve("shared"));
        Path marker = tempDir.resolve("command-ran");
        Path planted = writeConfig(shared, marker);
        // Stands in for "owned by someone else": the test cannot create a file as another user.
        Files.setPosixFilePermissions(planted, PosixFilePermissions.fromString("rw-rw-rw-"));

        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
        ProcessBuilder pb = new ProcessBuilder(java, "-cp", classpath,
                "com.homeofcode.wgkeyman.WgKeymanApplication", "peer", "sync");
        pb.directory(shared.toFile());
        pb.environment().remove("SPRING_CONFIG_LOCATION");
        pb.redirectErrorStream(true);
        Path log = tempDir.resolve("cli.log");
        pb.redirectOutput(log.toFile());
        Process process = pb.start();
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), "CLI did not finish");
        String output = Files.readString(log, StandardCharsets.UTF_8);

        assertFalse(Files.exists(marker), "the planted sync command was executed:\n" + output);
        assertNotEquals(0, process.exitValue(), output);
        assertTrue(output.contains("Refusing"), output);
        assertFalse(output.contains("\tat "), "stack trace instead of a message:\n" + output);
    }

    @Test
    void onlyRootOrTheCallerMayOwnTheConfiguration() {
        var ordinary = PosixFilePermissions.fromString("rw-r-----");
        assertNull(ConfigLoader.distrustReason("root", 0, "alice", ordinary));
        assertNull(ConfigLoader.distrustReason("alice", 1000, "alice", ordinary));
        // root running the CLI against a file the service account (or anyone else) could edit
        assertNotNull(ConfigLoader.distrustReason("wg-keyman", 990, "root", ordinary));
        assertNotNull(ConfigLoader.distrustReason("mallory", 1001, "alice", ordinary));
        // a name is not enough to be root
        assertNotNull(ConfigLoader.distrustReason("root", 1001, "alice", ordinary));
    }

    @Test
    void worldWritableIsRefusedWhoeverOwnsIt() {
        var open = PosixFilePermissions.fromString("rw-r--rw-");
        assertNotNull(ConfigLoader.distrustReason("root", 0, "alice", open));
        assertNotNull(ConfigLoader.distrustReason("alice", 1000, "alice", open));
        // group-writable is left to the administrator (root:wg-keyman 0660 is a deliberate choice)
        assertNull(ConfigLoader.distrustReason("root", 0, "alice", PosixFilePermissions.fromString("rw-rw----")));
    }

    @Test
    void configurationBehindTheCallersOwnSymlinkIsLoaded() throws Exception {
        Path real = writeConfig(Files.createDirectory(tempDir.resolve("etc")), tempDir.resolve("marker"));
        Path link = Files.createSymbolicLink(tempDir.resolve("application.properties"), real);
        System.setProperty("spring.config.location", link.toString());

        assertEquals("10.0.0.1", ConfigLoader.load().getProperty("wgmgr.server"));

        Files.setPosixFilePermissions(real, PosixFilePermissions.fromString("rw-rw-rw-"));
        assertThrows(ConfigurationException.class, ConfigLoader::load);
    }
}
