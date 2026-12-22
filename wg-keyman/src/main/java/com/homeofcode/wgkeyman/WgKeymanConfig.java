package com.homeofcode.wgkeyman;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

import jakarta.annotation.PostConstruct;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Pattern;

@Configuration
public class WgKeymanConfig {

    @Value("${wgmgr.server:}")
    private String serverAddress;

    @Value("${wgmgr.network:}")
    private String network;

    @Value("${wgmgr.server-endpoint:}")
    private String serverEndpoint;

    @Value("${wgmgr.server-public-key:}")
    private String serverPublicKey;

    @Value("${wgmgr.users-file:}")
    private String usersFilePath;

    @Value("${wgmgr.peers-file:peers.conf}")
    private String peersFile;

    @Value("${wgmgr.interface:wg0}")
    private String wgInterface;

    @Value("${wgmgr.sync-command:}")
    private String syncCommand;

    @Value("${wgmgr.sync-timeout-seconds:10}")
    private int syncTimeoutSeconds = 10;

    private volatile Map<String, Integer> userHostNumbers = new HashMap<>();
    // What the users file looked like when it was last read; null until the first load.
    private volatile FileStamp usersFileStamp;

    // Protected constructor for test subclasses
    protected WgKeymanConfig() {}

    /**
     * Build a config instance from a plain {@link Properties} bag instead of Spring's
     * {@code @Value} injection. Used by the administrative CLI, which loads the same
     * {@code application.properties} the server uses but does not boot Spring.
     *
     * <p>Defaults mirror the {@code @Value} defaults declared on the fields above. The same
     * {@link #init()} validation runs, so missing/invalid configuration fails fast.
     */
    public static WgKeymanConfig fromProperties(Properties props) {
        WgKeymanConfig c = new WgKeymanConfig();
        c.serverAddress = props.getProperty("wgmgr.server", "");
        c.network = props.getProperty("wgmgr.network", "");
        c.serverEndpoint = props.getProperty("wgmgr.server-endpoint", "");
        c.serverPublicKey = props.getProperty("wgmgr.server-public-key", "");
        c.usersFilePath = props.getProperty("wgmgr.users-file", "");
        c.peersFile = props.getProperty("wgmgr.peers-file", "peers.conf");
        c.wgInterface = props.getProperty("wgmgr.interface", "wg0");
        c.syncCommand = props.getProperty("wgmgr.sync-command", "");
        String syncTimeout = props.getProperty("wgmgr.sync-timeout-seconds", "10").trim();
        try {
            c.syncTimeoutSeconds = Integer.parseInt(syncTimeout);
        } catch (NumberFormatException e) {
            throw invalid("wgmgr.sync-timeout-seconds is not a number: '" + syncTimeout + "'.");
        }
        c.init();
        return c;
    }

    @PostConstruct
    public void init() {
        validateConfiguration();
        loadUsers();
    }

    /**
     * The form in which user identifiers (CNs, i.e. email addresses) are stored and compared
     * everywhere: trimmed and lower-cased. Providers do not report an address with consistent
     * capitalisation, and {@code users.lst} is typed by hand.
     */
    public static String normalizeCn(String cn) {
        return cn == null ? null : cn.trim().toLowerCase(Locale.ROOT);
    }

    /** Whether the configured VPN network is IPv6 (host numbers in users.lst are hex). */
    public boolean isNetworkIPv6() {
        return isIPv6(network.split("/")[0]);
    }

    /** Interface names as wg-quick accepts them; the name also ends up on a command line. */
    private static final Pattern INTERFACE_NAME = Pattern.compile("[a-zA-Z0-9_=+.-]{1,15}");

    private InetAddress serverInetAddress;
    private InetAddress networkBase;
    private int networkPrefix;

    private void validateConfiguration() {
        if (isBlank(serverAddress)) {
            throw invalid("wgmgr.server is not defined. Set the VPN server IP address.");
        }

        if (isBlank(network)) {
            throw invalid("wgmgr.network is not defined. Set the VPN network (e.g., 10.0.0.0/24 or fd00::/64).");
        } else if (!isValidNetworkFormat(network)) {
            throw invalid("wgmgr.network has invalid format: '" + network + "'. Expected format: IPv4/CIDR (e.g., 10.0.0.0/24) or IPv6/CIDR (e.g., fd00::/64).");
        }
        String[] networkParts = network.split("/");
        networkBase = parseIpLiteral(networkParts[0]);
        networkPrefix = Integer.parseInt(networkParts[1]);

        // Needed as an address, not just as text: users must not be given the server's own address.
        serverInetAddress = parseIpLiteral(serverAddress.trim().split("/")[0]);
        if (serverInetAddress == null) {
            throw invalid("wgmgr.server is not an IP address: '" + serverAddress
                    + "'. Set it to the server's address inside the VPN (e.g., 10.0.0.1 or fd00::1).");
        }

        if (isBlank(serverEndpoint)) {
            throw invalid("wgmgr.server-endpoint is not defined. Set the server endpoint (e.g., vpn.example.com:51820).");
        }

        if (isBlank(serverPublicKey)) {
            throw invalid("wgmgr.server-public-key is not defined. Set the WireGuard server's public key.");
        }
        // Every client configuration handed out carries this key. A placeholder or a mistyped key
        // would produce configurations that cannot connect, or that wg refuses to load.
        String keyProblem = WireguardService.publicKeyFormatProblem(serverPublicKey);
        if (keyProblem != null) {
            throw new ConfigurationException(
                    "wgmgr.server-public-key is not a WireGuard public key (" + keyProblem + ").",
                    "Set wgmgr.server-public-key to the server's public key, as printed by"
                            + " 'wg show <interface> public-key' on the VPN server.");
        }

        if (wgInterface == null || !INTERFACE_NAME.matcher(wgInterface).matches()) {
            throw invalid("wgmgr.interface is not a valid WireGuard interface name: '" + wgInterface
                    + "'. Use 1 to 15 letters, digits or any of _ = + . - (e.g., wg0).");
        }

        if (syncTimeoutSeconds < 1) {
            throw invalid("wgmgr.sync-timeout-seconds must be at least 1 (got " + syncTimeoutSeconds + ").");
        }

        if (isBlank(usersFilePath)) {
            throw invalid("wgmgr.users-file is not defined. Set the path to the users list file.");
        } else if (!Files.exists(Path.of(usersFilePath))) {
            throw invalid("Users file not found: " + usersFilePath);
        }
    }

    /**
     * A configuration problem. Thrown rather than exiting, so that the server reports it through
     * Spring Boot's startup failure report and the CLI through its own error handling.
     */
    private static ConfigurationException invalid(String message) {
        return new ConfigurationException(message,
                "Correct the setting in application.properties (see wg-keyman/README.md, 'Configuration').");
    }

    /**
     * Parse an IPv4 or IPv6 address written out as numbers. Never consults DNS, unlike
     * {@link InetAddress#getByName} on arbitrary text. Returns null if the text is not an address.
     */
    static InetAddress parseIpLiteral(String text) {
        if (text == null) {
            return null;
        }
        String t = text.trim();
        boolean looksLikeIpv4 = t.matches("\\d{1,3}(\\.\\d{1,3}){3}");
        boolean looksLikeIpv6 = t.contains(":") && t.matches("[0-9a-fA-F:.]+");
        if (looksLikeIpv4) {
            for (String octet : t.split("\\.")) {
                if (Integer.parseInt(octet) > 255) {
                    return null;
                }
            }
        } else if (!looksLikeIpv6) {
            return null;
        }
        try {
            // Four in-range octets, or text containing ':', is only ever parsed as a literal.
            return InetAddress.getByName(t);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private boolean isValidNetworkFormat(String network) {
        String[] parts = network.split("/");
        if (parts.length != 2) {
            return false;
        }
        String ip = parts[0];
        try {
            int cidr = Integer.parseInt(parts[1]);
            if (isIPv6(ip)) {
                return parseIpLiteral(ip) != null && cidr >= 0 && cidr <= 128;
            } else {
                // IPv4 validation
                String[] octets = ip.split("\\.");
                if (octets.length != 4) {
                    return false;
                }
                for (String octet : octets) {
                    int val = Integer.parseInt(octet);
                    if (val < 0 || val > 255) {
                        return false;
                    }
                }
                return cidr >= 0 && cidr <= 32;
            }
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private boolean isIPv6(String ip) {
        return ip.contains(":");
    }

    /**
     * (Re)load the users file. Whatever the file says wins, including "nobody": a users file that
     * has been emptied revokes everyone, rather than leaving the previous list authorized in memory.
     */
    private synchronized void loadUsers() {
        boolean firstLoad = usersFileStamp == null;
        boolean ipv6 = isIPv6(network.split("/")[0]);
        Map<String, Integer> newUserHostNumbers = new HashMap<>();
        Map<Integer, String> assigned = new HashMap<>();
        var path = Path.of(usersFilePath);
        // Taken before reading, and kept even if reading fails, so that a problem is reported once
        // rather than on every request, and a change made while reading triggers another reload.
        usersFileStamp = FileStamp.of(path);
        try {
            int lineNumber = 0;
            for (String line : Files.readAllLines(path)) {
                lineNumber++;
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                // Problems are reported by line number: the offending text may be exactly what
                // should not be echoed to a terminal or a log.
                String where = "Warning: users file line " + lineNumber + ": ";
                String[] parts = line.split("\\s+", 2);
                if (parts.length != 2) {
                    System.err.println(where + "expected 'HOST_NUMBER EMAIL'; line ignored.");
                    continue;
                }
                int hostNumber;
                try {
                    // For IPv6, parse host number as hex; for IPv4, parse as decimal
                    hostNumber = Integer.parseInt(parts[0], ipv6 ? 16 : 10);
                } catch (NumberFormatException e) {
                    System.err.println(where + "host number is not a " + (ipv6 ? "hexadecimal" : "decimal")
                            + " number; line ignored.");
                    continue;
                }
                String cn = normalizeCn(parts[1]);
                String problem = cnProblem(cn);
                if (problem == null) {
                    problem = hostNumberProblem(hostNumber);
                }
                // The first line to claim a host number or a name keeps it. Two users on one host
                // number would share an address, and WireGuard would route it to only one of them.
                if (problem == null && assigned.containsKey(hostNumber)) {
                    problem = "host number " + formatHostNumber(hostNumber) + " is already assigned to "
                            + assigned.get(hostNumber);
                }
                if (problem == null && newUserHostNumbers.containsKey(cn)) {
                    problem = cn + " is already listed with host number "
                            + formatHostNumber(newUserHostNumbers.get(cn));
                }
                if (problem != null) {
                    System.err.println(where + problem + "; line ignored, this entry is NOT authorized.");
                    continue;
                }
                assigned.put(hostNumber, cn);
                newUserHostNumbers.put(cn, hostNumber);
            }
        } catch (IOException e) {
            if (firstLoad) {
                throw new ConfigurationException("Could not read users file " + usersFilePath + ": " + e.getMessage(),
                        "Make the file named by wgmgr.users-file readable by the user wg-keyman runs as.");
            } else {
                // The file is replaced atomically by the CLI, so this is not a half-written file;
                // it is missing or unreadable. Keep the last list that could be read.
                System.err.println("Warning: Could not reload users file, keeping the previous users: " + e.getMessage());
                return;
            }
        }

        if (newUserHostNumbers.isEmpty()) {
            System.err.println("Warning: No users defined in users file " + usersFilePath + "; nobody is authorized.");
        }

        userHostNumbers = newUserHostNumbers;
        System.out.println("Loaded " + userHostNumbers.size() + " users from " + usersFilePath);
    }

    /** A host number as users.lst spells it: hexadecimal for an IPv6 network, decimal for IPv4. */
    public String formatHostNumber(int hostNumber) {
        return isNetworkIPv6() ? Integer.toHexString(hostNumber) : Integer.toString(hostNumber);
    }

    /** The largest host number {@link #getClientAddress} can turn into an address. */
    public static int maxHostNumber(boolean ipv6) {
        // IPv4: the host number replaces the last octet. IPv6: it is appended as one 16-bit group.
        return ipv6 ? 0xffff : 254;
    }

    /**
     * Why a user name (CN) cannot be used, or null if it can. A name is written to users.lst and
     * into a comment in the peers file, both of which are read back line by line, so it may not
     * contain anything that ends a line, separates fields or cannot be seen.
     */
    public static String cnProblem(String cn) {
        if (cn == null || cn.isEmpty()) {
            return "the user name is empty";
        }
        if (cn.length() > 254) {
            return "the user name is longer than 254 characters";
        }
        for (int i = 0; i < cn.length(); ) {
            int c = cn.codePointAt(i);
            if (Character.isWhitespace(c) || Character.isSpaceChar(c) || Character.isISOControl(c)
                    || Character.getType(c) == Character.FORMAT) {
                return "the user name contains whitespace or a control character";
            }
            i += Character.charCount(c);
        }
        return null;
    }

    /**
     * Why {@code hostNumber} cannot be given to a user under this configuration, or null if it can:
     * it must produce an address inside {@code wgmgr.network} that is not the network or broadcast
     * address and not the VPN server's own address.
     */
    public String hostNumberProblem(int hostNumber) {
        boolean ipv6 = isNetworkIPv6();
        int max = maxHostNumber(ipv6);
        String shown = "host number " + (ipv6 ? Integer.toHexString(hostNumber) : Integer.toString(hostNumber));
        if (hostNumber < 1 || hostNumber > max) {
            return shown + " is out of range (1-" + (ipv6 ? Integer.toHexString(max) : max) + ")";
        }
        String text = getClientAddress(hostNumber).split("/")[0];
        InetAddress client = parseIpLiteral(text);
        if (client == null) {
            return shown + " does not make a valid address with network " + network;
        }
        if (networkBase != null && !sameNetwork(client, networkBase, networkPrefix)) {
            return shown + " gives " + text + ", which is outside wgmgr.network " + network;
        }
        if (networkBase != null && client instanceof Inet4Address && networkPrefix <= 30) {
            String hostBits = hostBits(client, networkPrefix);
            if (!hostBits.contains("1")) {
                return shown + " gives " + text + ", the network address of " + network;
            }
            if (!hostBits.contains("0")) {
                return shown + " gives " + text + ", the broadcast address of " + network;
            }
        }
        if (client.equals(serverInetAddress)) {
            return shown + " gives " + text + ", the VPN server's own address (wgmgr.server)";
        }
        return null;
    }

    private static boolean sameNetwork(InetAddress a, InetAddress b, int prefix) {
        byte[] x = a.getAddress();
        byte[] y = b.getAddress();
        if (x.length != y.length) {
            return false;
        }
        for (int bit = 0; bit < prefix; bit++) {
            int mask = 0x80 >> (bit % 8);
            if ((x[bit / 8] & mask) != (y[bit / 8] & mask)) {
                return false;
            }
        }
        return true;
    }

    /** The bits of {@code address} after the first {@code prefix}, as a string of 0s and 1s. */
    private static String hostBits(InetAddress address, int prefix) {
        byte[] bytes = address.getAddress();
        StringBuilder bits = new StringBuilder();
        for (int bit = prefix; bit < bytes.length * 8; bit++) {
            bits.append((bytes[bit / 8] & (0x80 >> (bit % 8))) != 0 ? '1' : '0');
        }
        return bits.toString();
    }

    /**
     * Check if the users file has been modified and reload if necessary.
     */
    private void reloadUsersIfChanged() {
        if (usersFilePath == null || usersFilePath.isEmpty()) {
            return;
        }
        if (!FileStamp.of(Path.of(usersFilePath)).equals(usersFileStamp)) {
            System.out.println("Users file changed, reloading...");
            loadUsers();
        }
    }

    public String getServerAddress() {
        return serverAddress;
    }

    public String getNetwork() {
        return network;
    }

    public String getServerEndpoint() {
        return serverEndpoint;
    }

    public String getServerPublicKey() {
        return serverPublicKey;
    }

    public Map<String, Integer> getUserHostNumbers() {
        reloadUsersIfChanged();
        return userHostNumbers;
    }

    public String getUsersFile() {
        return usersFilePath;
    }

    public String getPeersFile() {
        return peersFile;
    }

    public String getWgInterface() {
        return wgInterface;
    }

    public String getSyncCommand() {
        return syncCommand;
    }

    /** How long the sync command may run before it is killed. */
    public int getSyncTimeoutSeconds() {
        return syncTimeoutSeconds;
    }

    /**
     * Get the client IP address based on the network and host number.
     * For IPv4: replaces the last octet (e.g., 10.0.0.0/24 + host 5 = 10.0.0.5/32)
     * For IPv6: appends host as hex to prefix (e.g., fd00::/64 + host 5 = fd00::5/128)
     */
    public String getClientAddress(int hostNumber) {
        String[] networkParts = network.split("/");
        String baseIp = networkParts[0];

        if (isIPv6(baseIp)) {
            // One group of an IPv6 address holds 16 bits; a larger number would be written as five
            // or more hex digits, which is not an address (fd00::10000).
            if (hostNumber < 1 || hostNumber > 0xffff) {
                throw new IllegalArgumentException(
                        "Host number out of range for IPv6 network (expected 1-ffff): " + Integer.toHexString(hostNumber));
            }
            // IPv6: append host number as hex to the prefix
            String prefix = baseIp.endsWith("::") ? baseIp : baseIp.replaceAll("::?$", "::");
            return prefix + Integer.toHexString(hostNumber) + "/128";
        } else {
            // IPv4: this implementation replaces the last octet, so the host must fit a single
            // octet (1-254, excluding the network and broadcast addresses).
            if (hostNumber < 1 || hostNumber > 254) {
                throw new IllegalArgumentException(
                        "Host number out of range for IPv4 network (expected 1-254): " + hostNumber);
            }
            String[] octets = baseIp.split("\\.");
            octets[3] = String.valueOf(hostNumber);
            return String.join(".", octets) + "/32";
        }
    }

    /**
     * Get the allowed IPs for the client (typically the VPN network).
     */
    public String getAllowedIps() {
        return network;
    }
}
