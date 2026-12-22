package com.homeofcode.wgkeyman;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

import com.homeofcode.wgkeyman.cli.AdminCli;

/**
 * Entry point for wg-keyman. Supports two modes:
 *
 * <ul>
 *   <li><b>Server mode</b>: with {@code serve} as the first argument, the full Spring Boot web
 *       server is started.</li>
 *   <li><b>CLI mode</b>: any other first argument is treated as an administrative subcommand
 *       (e.g. {@code user}, {@code peer}, {@code generate}) and is dispatched to PicoCLI
 *       <i>without</i> booting Spring. Configuration is read from the same
 *       {@code application.properties} the server uses (see {@link com.homeofcode.wgkeyman.cli.ConfigLoader}).</li>
 *   <li>With <b>no arguments</b>, the CLI help/usage message is printed.</li>
 * </ul>
 *
 * <p>Note: the server must be requested explicitly with {@code serve}; the systemd unit
 * ({@code wg-keyman.service}) is configured to do this.
 */
@SpringBootApplication
public class WgKeymanApplication {

    public static void main(String[] args) {
        if (isServerMode(args)) {
            // Drop the leading "serve" so it isn't passed on as a Spring argument.
            String[] serverArgs = Arrays.copyOfRange(args, 1, args.length);
            serverApplication().run(serverArgs);
        } else {
            // No arguments prints the CLI usage; any non-"serve" argument runs an admin command.
            int exitCode = AdminCli.run(args);
            System.exit(exitCode);
        }
    }

    /**
     * How the web server behaves unless the configuration says otherwise. These are defaults of the
     * application, not of the {@code application.properties} inside the jar, because a deployment's
     * own properties file replaces that one entirely: a setting that matters for safety must not
     * depend on every deployed file remembering to carry it. Any of them can still be overridden.
     *
     * <p>wg-keyman is meant to sit behind a TLS-terminating reverse proxy on the same host:
     * <ul>
     *   <li>listen on loopback only, so the plain-HTTP port cannot be reached around the proxy
     *       (from the internet or from inside the VPN) and forwarded headers cannot be spoofed</li>
     *   <li>let Tomcat apply {@code X-Forwarded-*} from that proxy, so the application knows the
     *       request was HTTPS (redirect URIs, HSTS)</li>
     *   <li>session cookie {@code Secure}, {@code HttpOnly}, {@code SameSite=Lax}; sessions end
     *       after 15 idle minutes</li>
     * </ul>
     */
    static Map<String, Object> serverDefaults() {
        Map<String, Object> defaults = new LinkedHashMap<>();
        defaults.put("server.address", "127.0.0.1");
        defaults.put("server.forward-headers-strategy", "native");
        defaults.put("server.servlet.session.cookie.secure", "true");
        defaults.put("server.servlet.session.cookie.http-only", "true");
        defaults.put("server.servlet.session.cookie.same-site", "lax");
        defaults.put("server.servlet.session.timeout", "15m");
        return defaults;
    }

    /** The web server application, with {@link #serverDefaults()} in place. */
    static SpringApplication serverApplication() {
        SpringApplication application = new SpringApplication(WgKeymanApplication.class);
        application.setDefaultProperties(serverDefaults());
        return application;
    }

    private static boolean isServerMode(String[] args) {
        return args.length > 0 && "serve".equals(args[0]);
    }
}
