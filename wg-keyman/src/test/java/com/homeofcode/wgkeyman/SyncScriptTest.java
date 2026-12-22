package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Tests for {@code wg-keyman-sync}, the root-side script that applies the peers file to WireGuard.
 * It is the trust boundary of the deployment: the peers file is written by the unprivileged web
 * service, so the script must accept exactly what {@link WireguardService} writes and refuse
 * anything that is not a plain list of peers.
 *
 * <p>The real {@code wg} and {@code wg-quick} need root and a live interface, so the script is run
 * with stand-ins on its PATH that record what they were given.
 */
class SyncScriptTest {

    private static final Path SCRIPT = Path.of("wg-keyman-sync").toAbsolutePath();
    private static final String SERVER_PRIVATE_KEY = "cm9vdC1vbmx5LXNlcnZlci1wcml2YXRlLWtleSEhISE=";

    @TempDir
    Path dir;

    private Path peers;
    private Path script;
    private Path applied;

    @BeforeEach
    void setUp() throws Exception {
        assumeTrue(Files.isExecutable(Path.of("/bin/bash")), "bash is needed to run the script");
        assertTrue(Files.exists(SCRIPT), "expected the script at " + SCRIPT);
        peers = dir.resolve("peers.conf");
        applied = dir.resolve("applied.conf");

        // Stand-ins: 'wg-quick strip' prints root's interface config, 'wg syncconf' keeps what it is given.
        Path bin = Files.createDirectory(dir.resolve("bin"));
        writeExecutable(bin.resolve("wg-quick"), "#!/bin/sh\n[ \"$1\" = strip ] || exit 64\n"
                + "printf '[Interface]\\nPrivateKey = " + SERVER_PRIVATE_KEY + "\\nListenPort = 51820\\n'\n");
        writeExecutable(bin.resolve("wg"), "#!/bin/sh\n[ \"$1\" = syncconf ] || exit 64\n"
                + "echo \"$2\" > " + dir.resolve("iface") + "\ncat \"$3\" > " + applied + "\n");

        // The script pins its own PATH; the copy under test gets one that finds the stand-ins first.
        String source = Files.readString(SCRIPT);
        String pinned = "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
        assertTrue(source.contains(pinned), "the script must pin PATH");
        script = dir.resolve("wg-keyman-sync");
        writeExecutable(script, source.replace(pinned, "export PATH=" + bin + ":/usr/bin:/bin"));
    }

    private static void writeExecutable(Path file, String content) throws IOException {
        Files.writeString(file, content);
        assertTrue(file.toFile().setExecutable(true));
    }

    private record Run(int exit, String output) {}

    private Run run(String... args) throws Exception {
        List<String> command = new ArrayList<>(List.of("/bin/bash", script.toString()));
        command.addAll(List.of(args));
        Path log = dir.resolve("run.log");
        Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        assertTrue(process.waitFor(30, TimeUnit.SECONDS));
        return new Run(process.exitValue(), Files.readString(log));
    }

    private Run check() throws Exception {
        return run("--check", "wg0", peers.toString());
    }

    private static String key(int seed) {
        byte[] b = new byte[32];
        b[0] = (byte) seed;
        b[31] = 1;
        return Base64.getEncoder().encodeToString(b);
    }

    private static String peer(String key) {
        return "[Peer]\nPublicKey = " + key + "\nAllowedIPs = 10.0.0.5/32\n";
    }

    @Test
    void acceptsWhatTheServiceWrites() throws Exception {
        var config = new WireguardServiceTest.TestWgKeymanConfig(Map.of("test@example.com", 5, "admin@example.com", 10))
                .withPeersFile(peers).withSyncCommand("none");
        WireguardService service = new WireguardService(config, false);
        assertTrue(service.processPublicKey("test@example.com", key(1)).valid());
        assertTrue(service.processPublicKey("admin@example.com", key(2)).valid());
        assertNull(service.addManualPeer(key(3), "fd00::30/128, 10.0.0.30/32"));

        Run run = check();
        assertEquals(0, run.exit(), run.output());
        assertTrue(run.output().contains("3 peers"), run.output());
    }

    @Test
    void appliesTheInterfaceConfigPlusOnlyTheCheckedPeerSettings() throws Exception {
        Files.writeString(peers, "# managed by wg-keyman\n[Peer] # alice\n# alice@example.com\nPublicKey=" + key(1)
                + "\nAllowedIPs = 10.0.0.5/32 , fd00::5/128\nPersistentKeepalive = 25\n\n" + peer(key(2)));

        Run run = run("wg0", peers.toString());
        assertEquals(0, run.exit(), run.output());

        String result = Files.readString(applied);
        assertEquals("wg0", Files.readString(dir.resolve("iface")).trim());
        assertTrue(result.startsWith("[Interface]\nPrivateKey = " + SERVER_PRIVATE_KEY), result);
        assertTrue(result.contains("PublicKey = " + key(1)), result);
        assertTrue(result.contains("AllowedIPs = 10.0.0.5/32,fd00::5/128"), result);
        assertTrue(result.contains("PublicKey = " + key(2)), result);
        assertFalse(result.contains("alice"), "comments from the peers file are not passed on");
        assertEquals(1, result.lines().filter(l -> l.startsWith("[Interface]")).count());
    }

    @Test
    void missingPeersFileMeansNoManagedPeers() throws Exception {
        Run run = run("wg0", peers.toString());
        assertEquals(0, run.exit(), run.output());
        assertFalse(Files.readString(applied).contains("[Peer]"));
    }

    @Test
    void refusesAnInterfaceSection() throws Exception {
        // The attack this boundary exists for: the web service swapping the server's key or port.
        Files.writeString(peers, "[Interface]\nPrivateKey = " + key(9) + "\nListenPort = 1\n\n" + peer(key(1)));
        assertRefusedAndNothingApplied(run("wg0", peers.toString()));

        Files.writeString(peers, peer(key(1)) + "[Interface]\nListenPort = 1\n");
        assertRefusedAndNothingApplied(run("wg0", peers.toString()));
    }

    @Test
    void refusesAnythingWgQuickWouldExecute() throws Exception {
        for (String hook : List.of("PostUp", "PreUp", "PostDown", "PreDown", "SaveConfig", "Table", "DNS")) {
            Files.writeString(peers, peer(key(1)) + hook + " = touch " + dir.resolve("pwned") + "\n");
            assertRefusedAndNothingApplied(run("wg0", peers.toString()));
        }
        assertFalse(Files.exists(dir.resolve("pwned")));
    }

    @Test
    void refusesMalformedPeers() throws Exception {
        List<String> bad = List.of(
                "[Peer]\nAllowedIPs = 10.0.0.5/32\n",                                         // no key
                "[Peer]\nPublicKey = " + key(1) + "\n",                                       // no addresses
                "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb60Y7YAf21J7YQMlNGC8HQ15=\nAllowedIPs = 10.0.0.5/32\n", // non-canonical
                "[Peer]\nPublicKey = " + key(1) + "\nPublicKey = " + key(2) + "\nAllowedIPs = 10.0.0.5/32\n",
                "[Peer]\nPublicKey = " + key(1) + "\nAllowedIPs = 10.0.0.5/32; reboot\n",
                "[Peer]\nPublicKey = " + key(1) + "\nAllowedIPs = $(reboot)\n",
                "[Peer]\nPublicKey = " + key(1) + "\nAllowedIPs = 10.0.0.5/32\nEndpoint = `reboot`:1\n",
                "PublicKey = " + key(1) + "\nAllowedIPs = 10.0.0.5/32\n",                     // outside any section
                "[Peer]\nPublicKey = " + key(1) + "\nAllowedIPs = 10.0.0.5/32\nsomething else\n");
        for (String content : bad) {
            Files.writeString(peers, content);
            Run run = check();
            assertNotEquals(0, run.exit(), "accepted:\n" + content);
        }
    }

    @Test
    void doesNotEchoTheContentItRefuses() throws Exception {
        // If the peers path were swapped for a link to some root-only file, its lines must not end
        // up in an error message.
        Files.writeString(peers, "root:$6$not-for-your-eyes:19000:0:99999:7:::\n");
        Run run = check();
        assertNotEquals(0, run.exit());
        assertFalse(run.output().contains("not-for-your-eyes"), run.output());
        assertTrue(run.output().contains("line 1"), run.output());
    }

    @Test
    void refusesASymlinkInPlaceOfThePeersFile() throws Exception {
        Path elsewhere = dir.resolve("elsewhere.conf");
        Files.writeString(elsewhere, peer(key(1)));
        Files.createSymbolicLink(peers, elsewhere);
        assertRefusedAndNothingApplied(run("wg0", peers.toString()));
    }

    @Test
    void refusesAnInterfaceNameThatIsNotAnInterfaceName() throws Exception {
        Files.writeString(peers, peer(key(1)));
        assertRefusedAndNothingApplied(run("wg0;reboot", peers.toString()));
        assertRefusedAndNothingApplied(run("../../etc/passwd", peers.toString()));
    }

    private void assertRefusedAndNothingApplied(Run run) {
        assertNotEquals(0, run.exit(), run.output());
        assertFalse(Files.exists(applied), "wg syncconf must not run for a refused file: " + run.output());
    }
}
