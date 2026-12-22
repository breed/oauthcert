package com.homeofcode.wgkeyman;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.web.ServerProperties;
import org.springframework.boot.web.server.Cookie;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;

import jakarta.servlet.ServletContext;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Starts the server the way {@code main} does, with a configuration file that says nothing about
 * binding, forwarded headers or cookies (the test {@code application.properties}), and checks what
 * it ends up with. A deployment's own properties file replaces the one in the jar, so safe values
 * cannot depend on that file mentioning them.
 */
class ServerDefaultsTest {

    private static ConfigurableApplicationContext context;

    @BeforeAll
    static void start() {
        context = WgKeymanApplication.serverApplication().run("--server.port=0");
    }

    @AfterAll
    static void stop() {
        if (context != null) {
            context.close();
        }
    }

    @Test
    void listensOnLoopbackOnly() throws Exception {
        InetAddress address = context.getBean(ServerProperties.class).getAddress();
        assertNotNull(address, "no bind address: Tomcat listens on every interface");
        assertTrue(address.isLoopbackAddress(), "bound to " + address);

        int port = ((ServletWebServerApplicationContext) context).getWebServer().getPort();
        try (Socket loopback = new Socket()) {
            loopback.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2000);
        }
        InetAddress external = nonLoopbackAddress();
        if (external != null) {
            try (Socket socket = new Socket()) {
                assertThrows(java.io.IOException.class,
                        () -> socket.connect(new InetSocketAddress(external, port), 2000),
                        "reachable on " + external);
            }
        }
    }

    private static InetAddress nonLoopbackAddress() throws Exception {
        for (var nic : java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())) {
            if (!nic.isUp() || nic.isLoopback()) {
                continue;
            }
            for (var address : java.util.Collections.list(nic.getInetAddresses())) {
                if (address instanceof java.net.Inet4Address) {
                    return address;
                }
            }
        }
        return null;
    }

    @Test
    void sessionCookieIsSecureHttpOnlyAndSameSiteLax() {
        ServletContext servletContext = ((ServletWebServerApplicationContext) context).getServletContext();
        assertTrue(servletContext.getSessionCookieConfig().isSecure(), "JSESSIONID without the Secure flag");
        assertTrue(servletContext.getSessionCookieConfig().isHttpOnly());
        assertEquals(Cookie.SameSite.LAX,
                context.getBean(ServerProperties.class).getServlet().getSession().getCookie().getSameSite());
    }

    @Test
    void sessionsExpireAfterFifteenMinutes() {
        ServletContext servletContext = ((ServletWebServerApplicationContext) context).getServletContext();
        assertEquals(15, servletContext.getSessionTimeout());
    }

    @Test
    void forwardedHeadersAreHandledByTomcat() {
        assertEquals(ServerProperties.ForwardHeadersStrategy.NATIVE,
                context.getBean(ServerProperties.class).getForwardHeadersStrategy());
    }
}
