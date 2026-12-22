package com.homeofcode.wgkeyman.cli;

import com.homeofcode.wgkeyman.ConfigurationException;
import com.homeofcode.wgkeyman.ManagedFiles;
import com.homeofcode.wgkeyman.WireguardService;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/**
 * Administrative command-line interface for wg-keyman. Runs without Spring; configuration comes
 * from {@link ConfigLoader}. Assembled and dispatched via {@link #run(String[])}.
 *
 * <pre>
 *   wg-keyman user list
 *   wg-keyman user add &lt;host-number&gt; &lt;cn&gt;
 *   wg-keyman user remove &lt;cn&gt;      (also removes the user's peer)
 *   wg-keyman peer list
 *   wg-keyman peer remove &lt;cn&gt;
 *   wg-keyman peer sync
 *   wg-keyman generate &lt;cn&gt;
 * </pre>
 */
@Command(name = "wg-keyman",
        mixinStandardHelpOptions = true,
        description = "Administrative CLI for wg-keyman. Use the 'serve' argument to start the web server instead.")
public class AdminCli implements Runnable {

    @CommandLine.Spec
    CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        // No subcommand given: show usage for the fully-assembled command tree.
        spec.commandLine().usage(System.out);
    }

    /** Build the command tree and execute it. Returns a process exit code. */
    public static int run(String[] args) {
        CliContext ctx = new CliContext();

        CommandLine user = new CommandLine(new GroupCommand())
                .addSubcommand("list", new UserListCommand(ctx))
                .addSubcommand("add", new UserAddCommand(ctx))
                .addSubcommand("remove", new UserRemoveCommand(ctx));
        user.getCommandSpec().usageMessage().description("Manage entries in users.lst.");

        CommandLine peer = new CommandLine(new GroupCommand())
                .addSubcommand("list", new PeerListCommand(ctx))
                .addSubcommand("remove", new PeerRemoveCommand(ctx))
                .addSubcommand("sync", new PeerSyncCommand(ctx));
        peer.getCommandSpec().usageMessage().description("Manage OAuth-registered WireGuard peers in the peers file.");

        CommandLine permpeers = new CommandLine(new GroupCommand())
                .addSubcommand("list", new PermPeerListCommand(ctx))
                .addSubcommand("add", new PermPeerAddCommand(ctx))
                .addSubcommand("remove", new PermPeerRemoveCommand(ctx));
        permpeers.getCommandSpec().usageMessage()
                .description("Manage permanent (manually-maintained, non-OAuth) WireGuard peers.");

        CommandLine root = new CommandLine(new AdminCli())
                .addSubcommand("user", user)
                .addSubcommand("peer", peer)
                .addSubcommand("permpeers", permpeers)
                .addSubcommand("generate", new GenerateCommand(ctx));

        // A configuration the CLI cannot or must not use is the administrator's to fix: say what is
        // wrong and how to fix it, rather than printing a stack trace.
        root.setExecutionExceptionHandler((exception, commandLine, parseResult) -> {
            if (exception instanceof ConfigurationException problem) {
                System.err.println("Error: " + problem.getMessage());
                if (problem.getAction() != null) {
                    System.err.println(problem.getAction());
                }
                return 1;
            }
            throw exception;
        });

        return root.execute(args);
    }

    /** A no-op parent that prints help when invoked without a subcommand. */
    @Command(mixinStandardHelpOptions = true)
    static class GroupCommand implements Runnable {
        @CommandLine.Spec
        CommandLine.Model.CommandSpec spec;

        @Override
        public void run() {
            spec.commandLine().usage(System.out);
        }
    }

    // ----------------------------------------------------------------------------------- user ---

    @Command(name = "list", description = "List configured users (host number and CN).")
    static class UserListCommand implements Callable<Integer> {
        private final CliContext ctx;

        UserListCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() throws Exception {
            List<UsersFile.Entry> entries = ctx.usersFile().list();
            if (entries.isEmpty()) {
                System.out.println("(no users configured)");
                return 0;
            }
            UsersFile uf = ctx.usersFile();
            for (UsersFile.Entry e : entries) {
                System.out.printf("%-8s %s%n", uf.formatHostNumber(e.hostNumber()), e.cn());
            }
            return 0;
        }
    }

    @Command(name = "add", description = "Add a user (host number + CN) to users.lst.")
    static class UserAddCommand implements Callable<Integer> {
        private final CliContext ctx;

        @Parameters(index = "0", paramLabel = "HOST_NUMBER",
                description = "Host number (decimal for IPv4 networks, hexadecimal for IPv6).")
        String hostNumber;

        @Parameters(index = "1", paramLabel = "CN", description = "Common name / email of the user.")
        String cn;

        UserAddCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() throws Exception {
            UsersFile uf = ctx.usersFile();
            int host;
            try {
                host = uf.parseHostNumber(hostNumber);
            } catch (NumberFormatException e) {
                String radix = ctx.config().isNetworkIPv6() ? "hexadecimal" : "decimal";
                System.err.println("Invalid host number (expected " + radix + "): " + hostNumber);
                return 2;
            }
            try {
                uf.add(host, cn);
            } catch (IllegalArgumentException e) {
                System.err.println(e.getMessage());
                return 1;
            }
            System.out.println("Added user " + cn + " (host " + uf.formatHostNumber(host) + ").");
            return 0;
        }
    }

    @Command(name = "remove",
            description = "Remove a user (by CN) from users.lst, remove their WireGuard peer, and sync WireGuard.")
    static class UserRemoveCommand implements Callable<Integer> {
        private final CliContext ctx;

        @Parameters(index = "0", paramLabel = "CN", description = "Common name / email of the user to remove.")
        String cn;

        UserRemoveCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() throws Exception {
            boolean removed = ctx.usersFile().remove(cn);
            // Removing the user from the list only stops them registering new keys. Their existing
            // peer has to go too, or they stay connected until someone remembers 'peer remove'.
            WireguardService.Change peer = ctx.service().removePeer(cn);
            if (!removed && !peer.changed() && peer.warning() == null) {
                System.err.println("No such user: " + cn);
                return 1;
            }
            if (removed) {
                System.out.println("Removed user " + cn + ".");
            } else {
                System.out.println("No user " + cn + " in users.lst.");
            }
            if (peer.changed()) {
                System.out.println("Removed the WireGuard peer for " + cn + " and synced WireGuard.");
            }
            if (peer.warning() != null) {
                System.err.println("Warning: " + peer.warning());
                return 1;
            }
            return 0;
        }
    }

    // ----------------------------------------------------------------------------------- peer ---

    @Command(name = "list", description = "List wg-keyman managed peers (CN and public key).")
    static class PeerListCommand implements Callable<Integer> {
        private final CliContext ctx;

        PeerListCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() {
            Map<String, String> peers = ctx.service().listPeers();
            if (peers.isEmpty()) {
                System.out.println("(no managed peers)");
                return 0;
            }
            for (Map.Entry<String, String> e : peers.entrySet()) {
                System.out.printf("%-40s %s%n", e.getKey(), e.getValue());
            }
            return 0;
        }
    }

    @Command(name = "remove", description = "Remove a managed peer (by CN) and sync WireGuard.")
    static class PeerRemoveCommand implements Callable<Integer> {
        private final CliContext ctx;

        @Parameters(index = "0", paramLabel = "CN", description = "Common name / email of the peer to remove.")
        String cn;

        PeerRemoveCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() {
            WireguardService.Change change = ctx.service().removePeer(cn);
            if (!change.changed()) {
                System.err.println(change.warning() != null ? "Warning: " + change.warning()
                        : "No such managed peer: " + cn);
                return 1;
            }
            System.out.println("Removed peer " + cn + ".");
            if (change.warning() != null) {
                System.err.println("Warning: " + change.warning());
                return 1;
            }
            return 0;
        }
    }

    @Command(name = "sync",
            description = "Rebuild the peers file from the current state (backing up the old one) and reload WireGuard.")
    static class PeerSyncCommand implements Callable<Integer> {
        private final CliContext ctx;

        PeerSyncCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() {
            String warning = ctx.service().save();
            if (warning != null) {
                System.err.println("Warning: " + warning);
                return 1;
            }
            System.out.println("Rebuilt peers file and synced WireGuard.");
            return 0;
        }
    }

    // ------------------------------------------------------------------------------ permpeers ---

    @Command(name = "list", description = "List permanent peers (public key and allowed IPs).")
    static class PermPeerListCommand implements Callable<Integer> {
        private final CliContext ctx;

        PermPeerListCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() {
            List<WireguardService.ManualPeer> peers = ctx.service().listManualPeers();
            if (peers.isEmpty()) {
                System.out.println("(no permanent peers)");
                return 0;
            }
            for (WireguardService.ManualPeer p : peers) {
                System.out.printf("%-46s %s%n", p.publicKey(), p.allowedIps());
            }
            return 0;
        }
    }

    @Command(name = "add", description = "Add a permanent peer and sync WireGuard.")
    static class PermPeerAddCommand implements Callable<Integer> {
        private final CliContext ctx;

        @Parameters(index = "0", paramLabel = "PUBLIC_KEY", description = "WireGuard public key of the peer.")
        String publicKey;

        @Parameters(index = "1", paramLabel = "ALLOWED_IPS",
                description = "AllowedIPs for the peer (e.g. fddd:277::5/128 or 10.0.0.5/32).")
        String allowedIps;

        PermPeerAddCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() {
            String warning;
            try {
                warning = ctx.service().addManualPeer(publicKey, allowedIps);
            } catch (IllegalArgumentException e) {
                System.err.println(e.getMessage());
                return 1;
            }
            if (warning != null) {
                System.err.println("Warning: " + warning);
                return 1;
            }
            System.out.println("Added permanent peer " + publicKey.trim() + ".");
            return 0;
        }
    }

    @Command(name = "remove", description = "Remove a permanent peer (by public key) and sync WireGuard.")
    static class PermPeerRemoveCommand implements Callable<Integer> {
        private final CliContext ctx;

        @Parameters(index = "0", paramLabel = "PUBLIC_KEY", description = "Public key of the peer to remove.")
        String publicKey;

        PermPeerRemoveCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() {
            WireguardService.Change change = ctx.service().removeManualPeer(publicKey);
            if (!change.changed()) {
                System.err.println(change.warning() != null ? "Warning: " + change.warning()
                        : "No such permanent peer: " + publicKey);
                return 1;
            }
            System.out.println("Removed permanent peer " + publicKey.trim() + ".");
            if (change.warning() != null) {
                System.err.println("Warning: " + change.warning());
                return 1;
            }
            return 0;
        }
    }

    // ------------------------------------------------------------------------------- generate ---

    @Command(name = "generate",
            description = "Print the WireGuard client config for a user, using their registered public key.")
    static class GenerateCommand implements Callable<Integer> {
        private final CliContext ctx;

        @Parameters(index = "0", paramLabel = "CN", description = "Common name / email of the user.")
        String cn;

        @Option(names = {"-o", "--output"}, description = "Write the config to this file instead of stdout.")
        Path output;

        GenerateCommand(CliContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Integer call() throws Exception {
            WireguardService service = ctx.service();

            if (!service.isAuthorizedUser(cn)) {
                System.err.println("User '" + cn + "' is not in users.lst.");
                return 1;
            }
            String publicKey = service.getPeerPublicKey(cn);
            if (publicKey == null) {
                System.err.println("No registered public key for '" + cn + "'. The user must submit a key first.");
                return 1;
            }

            String config = service.generateWireguardConfig(cn, publicKey);
            if (output != null) {
                // The user pastes their private key into this file, so nobody else gets to read it.
                ManagedFiles.writeOwnerOnly(output, config);
                System.out.println("Wrote config for " + cn + " to " + output);
            } else {
                System.out.print(config);
            }
            return 0;
        }
    }
}
