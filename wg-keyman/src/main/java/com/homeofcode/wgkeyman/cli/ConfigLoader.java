package com.homeofcode.wgkeyman.cli;

import com.homeofcode.wgkeyman.ConfigurationException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.Set;

/**
 * Loads the same {@code application.properties} the Spring Boot server uses, but without booting
 * Spring. Resolution order mirrors how the service is deployed (see {@code wg-keyman.service}):
 *
 * <ol>
 *   <li>{@code spring.config.location} system property, if set</li>
 *   <li>{@code SPRING_CONFIG_LOCATION} environment variable, if set (the systemd unit sets this)</li>
 *   <li>{@code application.properties} in the current working directory (the service's WorkingDirectory)</li>
 *   <li>{@code application.properties} bundled on the classpath (the in-jar defaults)</li>
 * </ol>
 *
 * <p>A location may be a file or a directory; for a directory we look for
 * {@code application.properties} inside it. A leading {@code file:} prefix and {@code optional:}
 * marker (Spring's syntax) are tolerated. Comma-separated locations are tried in order.
 *
 * <p>The configuration names files this process rewrites and a command ({@code wgmgr.sync-command})
 * it runs, and the CLI is normally run as root. So a configuration file is only used if nobody but
 * root or the person running the CLI could have written it: see {@link #distrustReason(Path)}. A
 * file that fails this is an error, not something to skip in favour of the next location, because
 * the next location is not the configuration the administrator thought they were using either.
 */
public final class ConfigLoader {

    private ConfigLoader() {}

    public static Properties load() {
        Properties props = new Properties();

        for (String location : candidateLocations()) {
            Path path = toPropertiesPath(location);
            if (path != null && Files.isRegularFile(path)) {
                String distrust = distrustReason(path);
                if (distrust != null) {
                    Path shown = path.toAbsolutePath().normalize();
                    throw new ConfigurationException(
                            "Refusing to load configuration from " + shown + ": " + distrust + ".",
                            "If this is not the configuration you meant, run the command from the"
                                    + " deployment directory or set SPRING_CONFIG_LOCATION to the right file."
                                    + " If it is, make it root's or your own and writable by nobody else,"
                                    + " for example: chown root " + shown + " && chmod o-w " + shown);
                }
                try (InputStream in = Files.newInputStream(path)) {
                    props.load(in);
                    System.err.println("Loaded configuration from " + path);
                    return props;
                } catch (IOException e) {
                    System.err.println("Warning: could not read " + path + ": " + e.getMessage());
                }
            }
        }

        // Fall back to the in-jar defaults on the classpath.
        try (InputStream in = ConfigLoader.class.getResourceAsStream("/application.properties")) {
            if (in != null) {
                props.load(in);
                System.err.println("Loaded configuration from classpath:/application.properties");
                return props;
            }
        } catch (IOException e) {
            System.err.println("Warning: could not read classpath application.properties: " + e.getMessage());
        }

        System.err.println("Warning: no application.properties found; using built-in defaults only.");
        return props;
    }

    /**
     * Why the file at {@code path} must not be used as configuration, or null if it may be: it, and
     * the symbolic link leading to it if there is one, must belong to root or to the user running
     * this process, and the file must not be writable by everyone.
     */
    static String distrustReason(Path path) {
        try {
            if (Files.getFileStore(path).supportsFileAttributeView("posix")) {
                String currentUser = System.getProperty("user.name");
                if (Files.isSymbolicLink(path)) {
                    PosixFileAttributes link = Files.readAttributes(path, PosixFileAttributes.class,
                            LinkOption.NOFOLLOW_LINKS);
                    int linkUid = (Integer) Files.getAttribute(path, "unix:uid", LinkOption.NOFOLLOW_LINKS);
                    // A link's own permission bits mean nothing; only who made it matters.
                    String reason = distrustReason(link.owner().getName(), linkUid, currentUser, Set.of());
                    if (reason != null) {
                        return "it is a symbolic link, and " + reason.replaceFirst("^it", "the link");
                    }
                }
                PosixFileAttributes file = Files.readAttributes(path, PosixFileAttributes.class);
                int uid = (Integer) Files.getAttribute(path, "unix:uid");
                return distrustReason(file.owner().getName(), uid, currentUser, file.permissions());
            }
            return null; // no owners or modes to go by on this file system
        } catch (IOException | UnsupportedOperationException | IllegalArgumentException e) {
            return "its owner and permissions could not be checked (" + e.getMessage() + ")";
        }
    }

    /** The rule itself, separated from the file system so it can be tested with other owners. */
    static String distrustReason(String ownerName, int ownerUid, String currentUser,
                                 Set<PosixFilePermission> permissions) {
        boolean ownedByRoot = ownerUid == 0;
        boolean ownedByCaller = ownerName != null && ownerName.equals(currentUser);
        if (!ownedByRoot && !ownedByCaller) {
            return "it is owned by '" + ownerName + "', not by root or by you (" + currentUser + ")";
        }
        if (permissions.contains(PosixFilePermission.OTHERS_WRITE)) {
            return "it is writable by every user on this machine";
        }
        return null;
    }

    private static List<String> candidateLocations() {
        List<String> locations = new ArrayList<>();
        addAll(locations, System.getProperty("spring.config.location"));
        addAll(locations, System.getenv("SPRING_CONFIG_LOCATION"));
        locations.add("application.properties");
        return locations;
    }

    private static void addAll(List<String> out, String commaSeparated) {
        if (commaSeparated == null || commaSeparated.isBlank()) {
            return;
        }
        for (String part : commaSeparated.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                out.add(trimmed);
            }
        }
    }

    private static Path toPropertiesPath(String location) {
        String loc = location;
        if (loc.startsWith("optional:")) {
            loc = loc.substring("optional:".length());
        }
        if (loc.startsWith("file:")) {
            loc = loc.substring("file:".length());
        }
        if (loc.isEmpty()) {
            return null;
        }
        Path path = Path.of(loc);
        // A directory location means "look for application.properties inside it".
        if (Files.isDirectory(path) || loc.endsWith("/")) {
            return path.resolve("application.properties");
        }
        return path;
    }
}
