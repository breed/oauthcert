package com.homeofcode.wgkeyman.cli;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/** What 'user add' refuses to write into users.lst. */
class UsersFileValidationTest {

    private static final String ORIGINAL = "5 test@example.com\n";

    @TempDir
    Path tempDir;

    private Path file;

    @BeforeEach
    void setUp() throws Exception {
        file = tempDir.resolve("users.lst");
        Files.writeString(file, ORIGINAL);
    }

    private void assertRefused(boolean ipv6, int hostNumber, String cn) throws Exception {
        UsersFile users = new UsersFile(file.toString(), ipv6);
        assertThrows(IllegalArgumentException.class, () -> users.add(hostNumber, cn),
                "accepted host " + hostNumber + " for " + cn.replaceAll("\\p{Cntrl}", "?"));
        assertEquals(ORIGINAL, Files.readString(file), "a refused add changed the file");
    }

    @Test
    void ipv4HostNumberMustFitTheLastOctet() throws Exception {
        assertRefused(false, 0, "a@example.com");
        assertRefused(false, 255, "a@example.com");
        assertRefused(false, 300, "a@example.com");
        assertRefused(false, -1, "a@example.com");

        new UsersFile(file.toString(), false).add(254, "a@example.com");
        assertTrue(Files.readString(file).contains("254 a@example.com"));
    }

    @Test
    void ipv6HostNumberMustFitOneGroup() throws Exception {
        assertRefused(true, 0x10000, "a@example.com");
        assertRefused(true, 0, "a@example.com");

        new UsersFile(file.toString(), true).add(0xffff, "a@example.com");
        assertTrue(Files.readString(file).contains("ffff a@example.com"));
    }

    @Test
    void nameMayNotContainWhitespaceOrControlCharacters() throws Exception {
        assertRefused(false, 9, "two words@example.com");
        assertRefused(false, 9, "tab\there@example.com");
        assertRefused(false, 9, "bell\u0007@example.com");
        assertRefused(false, 9, "nbsp\u00a0@example.com");
        assertRefused(false, 9, "   ");
        // a second line smuggled in with the name: it would authorize someone else
        assertRefused(false, 9, "a@example.com\n10 intruder@example.com");
        assertRefused(false, 9, "a@example.com\r10 intruder@example.com");
    }
}
