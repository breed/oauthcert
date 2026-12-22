package com.homeofcode.wgkeyman.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Runs several real admin CLI processes against one peers file at the same time. Each reads the
 * file, adds its own peer and writes it back; without a cross-process lock around that
 * read-modify-write, the processes overwrite each other's additions.
 */
class CrossProcessLockingTest {

    private static final int PROCESSES = 8;

    @TempDir
    Path tempDir;

    private static String key(int seed) {
        byte[] b = new byte[32];
        b[0] = (byte) seed;
        b[31] = 1;
        return Base64.getEncoder().encodeToString(b);
    }

    @Test
    void concurrentCliProcessesDoNotLoseEachOthersChanges() throws Exception {
        Files.writeString(tempDir.resolve("users.lst"), "5 test@example.com\n");
        Files.writeString(tempDir.resolve("peers.conf"), "");
        Path props = tempDir.resolve("application.properties");
        Files.writeString(props, String.join("\n",
                "wgmgr.server=10.0.0.1",
                "wgmgr.network=10.0.0.0/24",
                "wgmgr.server-endpoint=vpn.example.com:51820",
                "wgmgr.server-public-key=TestServerPublicKey123456789012345678901234=",
                "wgmgr.users-file=" + tempDir.resolve("users.lst"),
                "wgmgr.peers-file=" + tempDir.resolve("peers.conf"),
                "wgmgr.sync-command=echo synced",
                ""));

        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));

        List<Process> processes = new ArrayList<>();
        for (int i = 0; i < PROCESSES; i++) {
            ProcessBuilder pb = new ProcessBuilder(java, "-cp", classpath,
                    "-Dspring.config.location=" + props,
                    "com.homeofcode.wgkeyman.WgKeymanApplication",
                    "permpeers", "add", key(i + 1), "10.0.0." + (100 + i) + "/32");
            pb.redirectErrorStream(true);
            pb.redirectOutput(tempDir.resolve("cli-" + i + ".log").toFile());
            processes.add(pb.start());
        }
        for (int i = 0; i < PROCESSES; i++) {
            Process p = processes.get(i);
            assertTrue(p.waitFor(120, TimeUnit.SECONDS), "CLI process " + i + " did not finish");
            assertEquals(0, p.exitValue(), Files.readString(tempDir.resolve("cli-" + i + ".log")));
        }

        String content = Files.readString(tempDir.resolve("peers.conf"));
        List<Integer> lost = new ArrayList<>();
        for (int i = 0; i < PROCESSES; i++) {
            if (!content.contains(key(i + 1))) {
                lost.add(i);
            }
        }
        assertTrue(lost.isEmpty(), "peers added by processes " + lost + " were overwritten:\n" + content);
    }
}
